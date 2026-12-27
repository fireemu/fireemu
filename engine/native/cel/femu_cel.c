#include "femu_cel_accessors_impl.h"
#include "femu_ref.h"

uint8_t femu_cel_step_kleene_binop(bool is_or, uint8_t lhs4, uint8_t rhs4)
  _requires(lhs4 <= 3U && rhs4 <= 3U)
  _ensures(return <= 3U)
  _ensures(return == (lhs4 == 3 || rhs4 == 3 ? 3 :
                      (is_or ? (lhs4 == 1 || rhs4 == 1 ? 1 : (lhs4 == 0 && rhs4 == 0 ? 0 : 2)) :
                               (lhs4 == 0 || rhs4 == 0 ? 0 : (lhs4 == 1 && rhs4 == 1 ? 1 : 2)))))
{
  if (lhs4 == 3U || rhs4 == 3U) {
    return 3U;
  }
  if (is_or) {
    if (lhs4 == 1U || rhs4 == 1U) {
      return 1U;
    }
    if (lhs4 == 0U && rhs4 == 0U) {
      return 0U;
    }
    return 2U;
  }
  if (lhs4 == 0U || rhs4 == 0U) {
    return 0U;
  }
  if (lhs4 == 1U && rhs4 == 1U) {
    return 1U;
  }
  return 2U;
}

/* A missing get takes precedence over a false comparison against null. */
static inline uint8_t femu_cel_storage_trace(bool enabled, bool missing, uint8_t result)
  _requires(result <= 3U)
  _ensures(return == (!enabled || result == 1 ? 0 : missing ? 1 : result == 0 ? 2 : 3))
{
  if (!enabled || result == 1U) return 0U;
  if (missing) return 1U;
  return result == 0U ? 2U : 3U;
}

/* The whole file is visible to PAL: scripts/verify-pal.sh translates only the functions it lists
 * (--only-function), so the rest needs no guard. */

#include "femu_diagnostic.h"
#include <errno.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "FemuCelSpec.h"
#include "femu_crypto.h"
#include "femu_dec2flt.h"
#include "femu_json.h"
#include "femu_cel_lex.h"
#include "femu_cel_abstract.h"
#include "femu_cel_arithmetic.h"
#include "femu_cel_document.h"
#include "femu_cel_graph.h"
#include "femu_cel_java.h"
#include "femu_cel_text.h"
#include "femu_cel_rules.h"
_Static_assert(FEMU_CEL_MAX_FN_ARGS == 7U, "femu_cel_arity_over counts on 7 arguments");
#include "femu_cel_constants.h"
#include "femu_cel_parser.h"
#include "femu_cel_pairs.h"
#include "femu_cel_trivia.h"
#include "femu_cel_scan.h"
#include "femu_cel_source.h"
#include "femu_cel_timestamp.h"
#include "femu_rtdb_json.h"
#include "femu_rtdb_key.h"

#define CEL_LITERAL_BYTES(literal) ((const uint8_t *)("" literal)), (sizeof("" literal) - 1U)
#define CEL_PATH_MARKERS CEL_LITERAL_BYTES(FEMU_CEL_ABSTRACT_SEGMENT), CEL_LITERAL_BYTES(FEMU_CEL_ABSTRACT_PREFIX), CEL_LITERAL_BYTES(FEMU_CEL_ABSTRACT_LIST_PREFIX)

/* --- Namespace IDs --- */
enum {
  CEL_NS_MATH = 1,
  CEL_NS_HASHING = 2,
  CEL_NS_DURATION = 3,
  CEL_NS_TIMESTAMP = 4,
  CEL_NS_LATLNG = 5,
  CEL_NS_FIRESTORE = 6
};

/* --- `is <type>` IDs --- */
typedef enum {
  CEL_IS_BOOL = 0,
  CEL_IS_BYTES,
  CEL_IS_DURATION,
  CEL_IS_FLOAT,
  CEL_IS_INT,
  CEL_IS_LATLNG,
  CEL_IS_LIST,
  CEL_IS_MAP,
  CEL_IS_NUMBER,
  CEL_IS_PATH,
  CEL_IS_SET,
  CEL_IS_STRING,
  CEL_IS_TIMESTAMP
} cel_is_type_t;

/* --- AST Definitions (Compile-time arena allocated) --- */

typedef enum {
  CEL_AST_NULL = 0,
  CEL_AST_BOOL,
  CEL_AST_INT,
  CEL_AST_FLOAT,
  CEL_AST_STR,
  CEL_AST_IDENT,
  CEL_AST_MEMBER,
  CEL_AST_INDEX,
  CEL_AST_SLICE,
  CEL_AST_CALL,
  CEL_AST_UNARY_NOT,
  CEL_AST_UNARY_NEG,
  CEL_AST_BINOP,
  CEL_AST_TERNARY,
  CEL_AST_LIST,
  CEL_AST_MAP,
  CEL_AST_PATH,
  CEL_AST_IS
} cel_ast_kind_t;

typedef enum {
  CEL_BOP_OR = 0,
  CEL_BOP_AND,
  CEL_BOP_EQ,
  CEL_BOP_NE,
  CEL_BOP_LT,
  CEL_BOP_LE,
  CEL_BOP_GT,
  CEL_BOP_GE,
  CEL_BOP_IN,
  CEL_BOP_ADD,
  CEL_BOP_SUB,
  CEL_BOP_MUL,
  CEL_BOP_DIV,
  CEL_BOP_MOD
} cel_binop_t;

_Static_assert(CEL_BOP_ADD == 9 && CEL_BOP_SUB == 10 && CEL_BOP_MUL == 11, "femu_cel_integer_calc uses the bytecode operator IDs");

typedef enum {
  CEL_PSEG_LITERAL = 0,
  CEL_PSEG_CAPTURE,
  CEL_PSEG_WILDCARD_REC, /* `{name=**}` */
  CEL_PSEG_BINDING       /* `$(expr)` */
} cel_pseg_kind_t;

typedef struct cel_ast_expr cel_ast_expr_t;

typedef struct {
  cel_pseg_kind_t kind;
  uint32_t capture_offset;
  femu_slice_t text;
  cel_ast_expr_t *bind_expr;
  uint32_t line;
  uint32_t col;
} cel_path_seg_t;

typedef struct {
  femu_slice_t key;
  cel_ast_expr_t *val;
} cel_ast_kv_t;

struct cel_ast_expr {
  cel_ast_kind_t kind;
  uint32_t start, end;
  uint32_t parens;
  uint32_t line;
  uint32_t col;
  union {
    bool bool_v;
    int64_t int_v;
    double float_v;
    femu_slice_t str_v;
    struct {
      cel_ast_expr_t *obj;
      femu_slice_t name;
    } member_v;
    struct {
      cel_ast_expr_t *obj;
      cel_ast_expr_t *idx;
    } index_v;
    struct {
      cel_ast_expr_t *obj;
      cel_ast_expr_t *lo;
      cel_ast_expr_t *hi;
    } slice_v;
    struct {
      cel_ast_expr_t *callee;
      _array cel_ast_expr_t **args;
      uint32_t argc;
      int32_t regex_slot; /* `>= 0` when precompiled literal regex */
    } call_v;
    cel_ast_expr_t *unary_v;
    struct {
      cel_binop_t op;
      cel_ast_expr_t *lhs;
      cel_ast_expr_t *rhs;
    } bin_v;
    struct {
      cel_ast_expr_t *cond;
      cel_ast_expr_t *then_e;
      cel_ast_expr_t *else_e;
    } tern_v;
    struct {
      _array cel_ast_expr_t **items;
      uint32_t count;
    } list_v;
    struct {
      _array cel_ast_kv_t *entries;
      uint32_t count;
    } map_v;
    struct {
      _array cel_path_seg_t *segs;
      uint32_t count;
    } path_v;
    struct {
      cel_ast_expr_t *expr;
      cel_is_type_t is_type;
    } is_v;
  } u;
};

/* --- Flat Bytecode Representation --- */

typedef enum {
  BC_CHARGE = 0,
  BC_OBSERVE,
  BC_PUSH_NULL,
  BC_PUSH_BOOL,
  BC_PUSH_INT,
  BC_PUSH_FLOAT,
  BC_PUSH_STR,
  BC_LOAD_VAR,
  BC_MEMBER,
  BC_INDEX,
  BC_SLICE,
  BC_UNARY_NOT,
  BC_UNARY_NEG,
  BC_BINOP,
  BC_OR_STEP,
  BC_OR_JOIN,
  BC_AND_STEP,
  BC_AND_JOIN,
  BC_TERNARY_COND,
  BC_JUMP,
  BC_IS_TYPE,
  BC_MAKE_LIST,
  BC_MAKE_MAP,
  BC_MAKE_PATH,
  BC_CALL_USER,
  BC_CALL_GLOBAL,
  BC_CALL_METHOD,
  BC_RET
} cel_bc_op_t;

typedef struct {
  uint8_t op;
  uint8_t subop;
  uint16_t argc;
  uint32_t a;
  uint32_t b;
} cel_bc_inst_t;

typedef struct {
  femu_slice_t name;
  uint32_t entry_pc;
} cel_let_compiled_t;

typedef struct {
  femu_slice_t name;
  uint32_t scope_id;
  uint32_t param_count;
  femu_slice_t params[FEMU_CEL_MAX_FN_ARGS];
  bool database_param;
  uint32_t let_count;
  cel_let_compiled_t lets[FEMU_CEL_MAX_LET_BINDINGS];
  size_t declaration;
  uint32_t body_pc;
  uint32_t line;
  uint32_t col;
  /* Temporary AST pointers used during compile/lint */
  cel_ast_expr_t *let_asts[FEMU_CEL_MAX_LET_BINDINGS];
  cel_ast_expr_t *body_ast;
} cel_fn_compiled_t;

typedef struct {
  uint8_t method_mask; /* Bitmask matching `FemuCelSpec_cel_rule_covers_method` */
  bool unconditional;
  uint32_t cond_pc;
  cel_ast_expr_t *cond_ast;
} cel_allow_compiled_t;

typedef struct cel_match_block cel_match_block_t;

struct cel_match_block {
  uint32_t scope_id;
  uint32_t parent_scope_id;
  cel_path_seg_t *path;
  uint32_t path_len;
  cel_allow_compiled_t *allows;
  uint32_t allow_count;
  cel_match_block_t *children;
  uint32_t child_count;
  uint32_t line;
  uint32_t col;
};

typedef struct {
  femu_cel_service_t kind;
  uint32_t root_scope_id;
  cel_match_block_t *blocks;
  uint32_t block_count;
} cel_service_compiled_t;

typedef struct {
  bool captures_database;
  uint32_t parent_scope_id; /* `UINT32_MAX` for root */
  uint32_t cap_bind_count;  /* Lexical outer match captures visible in this scope */
} cel_scope_info_t;

/* A hash index from a key to an entry id (functions by scope and name, string constants by pointer and length), so
 * that the compiler's lookups do not walk every earlier entry. `off`: a growth failed and lookups walk the entries. */
typedef struct {
  cel_index_slot_t *slots;
  uint64_t cap, count;
  bool off;
} cel_index_t;

/* Built by one compiler. After publication only refs changes. */
struct femu_cel_program {
  femu_ref_t refs;
  femu_slice_t source;
  bool has_storage;
  femu_arena_t arena;
  uint8_t rules_version; /* `1` or `2` */

  cel_scope_info_t *scopes;
  uint32_t scope_count, scope_cap;
  bool local_database, warned_database;

  cel_fn_compiled_t *fns;
  uint32_t fn_count, fn_cap;
  cel_index_t fn_index;  /* (scope, name) -> function */
  cel_index_t str_index; /* (pointer, length) of a constant's string -> its first constant */

  cel_service_compiled_t *services;
  uint32_t service_count;

  femu_cel_position_t *positions;
  uint32_t expression_count, position_cap;
  cel_bc_inst_t *code;
  uint32_t code_count;
  uint32_t code_cap;

  cel_const_t *consts;
  uint32_t const_count;
  uint32_t const_cap;

  femu_re2_prog_t *regexes;
  uint32_t regex_count;
  uint32_t regex_cap;

  /* Reference `ast::LoneSurrogates::Production` (the strict profile): halves cut from surrogate pairs become
   * `Fragment` (or error when combined with other text) and regexes reject lone-surrogate patterns / replace / split. */
  bool lone_surrogates_production;
  femu_cel_err_t compile_err;
};

/* --- Lexer & Recursive-Descent Parser --- */

typedef enum {
  TOK_EOF = 0,
  TOK_IDENT,
  TOK_INT_U64, /* Magnitude `0..=9223372036854775808ULL` */
  TOK_FLOAT,
  TOK_STR,
  TOK_PUNCT
} cel_tok_kind_t;
_Static_assert(TOK_IDENT == 1 && TOK_PUNCT == 5, "Token codes used by tok_is_ident and tok_is_punct");
_Static_assert(FEMU_CEL_MAX_SOURCE_BYTES == 262144, "Source limit used by parser_line_col");

typedef struct {
  cel_tok_kind_t kind;
  femu_slice_t text;
  uint64_t u64_v;
  double f64_v;
  uint32_t line;
  uint32_t col;
  size_t start_pos, end_pos;
} cel_tok_t;

typedef struct {
  const uint8_t *src;
  size_t len;
  size_t pos;
  uint32_t expr_depth;
  femu_cel_err_t err;
  size_t err_offset;
  femu_cel_report_t *report;
  femu_cel_diagnostic_t diagnostic;
  femu_cel_program_t *rs;
  /* The last position asked for, with its line and column counted from zero. */
  size_t seen_pos;
  uint32_t seen_line, seen_col;
} cel_parser_t;

/* The one-based line and column of `offset` (at most `len`) in `src[0..len)`, a source under 256 KiB. */
static void compute_line_col(_array const uint8_t *src, size_t len, size_t offset, _out uint32_t *out_line,
                             _out uint32_t *out_col)
  _requires(len <= src._length && len < FEMU_CEL_MAX_SOURCE_BYTES)
  _ensures((_Bool)_inline_pulse(UInt32.v $(*out_line) == 1 + CelLineCol.lines (reveal val_src) 0
      (if SizeT.v $(offset) > SizeT.v $(len) then SizeT.v $(len) else SizeT.v $(offset)) 0))
  _ensures((_Bool)_inline_pulse(UInt32.v $(*out_col) == 1 + CelLineCol.cols (reveal val_src) 0
      (if SizeT.v $(offset) > SizeT.v $(len) then SizeT.v $(len) else SizeT.v $(offset)) 0))
{
  size_t end = offset > len ? len : offset;
  uint32_t line = 0U;
  uint32_t col = 0U;
  femu_cel_line_col(src, 0U, end, 0U, 0U, &line, &col);
  *out_line = line + 1U;
  *out_col = col + 1U;
}

/* Format only bounded printable text. Decoded escape sequences must never
 * inject controls or an embedded terminator into an error response. */
static void report_text(femu_cel_report_t *r, const char *format, femu_slice_t text) {
  if (r == NULL || !femu_cel_printable(text.ptr, text.len, sizeof r->message)) return;
  int n = snprintf(r->message, sizeof r->message, format, (int)text.len,
                   text.len ? (const char *)text.ptr : "");
  r->complete = femu_cel_printed(n, sizeof r->message);
}

bool femu_cel_render_report(const femu_cel_report_t *r, bool official, char *out, size_t capacity) {
  if (!r || !r->complete || !out || !capacity) return false;
  int n = snprintf(out, capacity, official ? "Error compiling rules:\nL%u:%u %.*s" : "%u:%u: %.*s",
                   r->line, r->column, (int)sizeof r->message, r->message);
  return n >= 0 && (size_t)n < capacity;
}

/* Preserve the code and location of the first failure while recursive callers unwind. */
static bool p_fail(femu_cel_err_t *error, size_t *offset, femu_cel_err_t err, size_t off)
  _ensures(!return)
  _ensures(_old(*error) == 0 ==> *error == err && *offset == off)
  _ensures(_old(*error) != 0 ==> *error == _old(*error) && *offset == _old(*offset))
{
  if (*error == FEMU_CEL_OK) {
    *error = err;
    *offset = off;
  }
  return false;
}

static femu_slice_t arena_dup_slice(femu_arena_t *arena, const uint8_t *ptr, size_t len) {
  uint8_t *dst = (uint8_t *)femu_arena_alloc(arena, len == 0U ? 1U : len);
  if (dst == NULL) {
    return femu_slice_from_bytes(NULL, 0U);
  }
  if (len > 0U) {
    memcpy(dst, ptr, len);
  }
  return femu_slice_from_bytes(dst, len);
}

static bool skip_trivia(cel_parser_t *p) {
  size_t bad = p->len;
  p->pos = femu_cel_trivia_end(p->src, p->len, p->pos, &bad);
  if (bad == p->len) return true;
  if (p->report) report_text(p->report, "%.*s", femu_slice_from_cstr("unterminated block comment"));
  return p_fail(&p->err, &p->err_offset, FEMU_CEL_ERR_SYNTAX, bad);
}

/* Append `cp` in WTF-8, pairing an immediately preceding high surrogate (`0xD800..0xDBFF`)
 * with a low surrogate (`0xDC00..0xDFFF`) into one 4-byte UTF-8 supplementary character
 * (matching `fireemu_core_rules::value::string_from_pieces`). */
static void append_wtf8_cp(_array uint8_t *buf, size_t *blen_io, uint32_t cp)
  _requires(*blen_io <= buf._length && buf._length - *blen_io >= 4 && cp <= 1114111)
  _ensures(buf._length == _old(buf._length))
  _ensures((cp >= 56320 && cp <= 57343 && _old(*blen_io) >= 3 && _old(buf[*blen_io - 3]) == 237 &&
            _old(buf[*blen_io - 2]) >= 160 && _old(buf[*blen_io - 2]) <= 175 && _old(buf[*blen_io - 1]) >= 128 &&
            _old(buf[*blen_io - 1]) <= 191) ? *blen_io == _old(*blen_io) + 1
           : *blen_io == _old(*blen_io) + (cp <= 127 ? 1 : (cp <= 2047 ? 2 : (cp <= 65535 ? 3 : 4))))
{
  size_t blen = *blen_io;
  if (femu_cel_joins_high(buf, blen, cp)) {
    uint32_t hi = femu_cel_lone_unit_value(buf, blen - 3U);
    uint32_t pair_cp = femu_cel_surrogate_pair(hi, cp);
    blen -= 3U;
    blen += femu_cel_utf8_put(buf + blen, pair_cp);
    *blen_io = blen;
    return;
  }
  *blen_io = blen + femu_cel_utf8_put(buf + blen, cp);
}

static bool lex_string(cel_parser_t *p, uint8_t quote, cel_tok_t *out) {
  size_t start = p->pos;
  p->pos++; /* consume opening quote */

  /* Decoding writes at most three bytes per byte of the literal's body, which ends at femu_cel_string_stop: sizing by
   * the rest of the source made each literal cost the source's length (quadratic in the number of literals). */
  size_t max_out = (femu_cel_string_stop(p->src, p->len, p->pos, quote) - start) * 3U + 4U;
  uint8_t *buf = (uint8_t *)malloc(max_out);
  if (buf == NULL) return p_fail(&p->err, &p->err_offset, FEMU_CEL_ERR_OOM, start);
  size_t blen = 0U;

  while (p->pos < p->len) {
    uint8_t c = p->src[p->pos];
    if (c == '\n' || c == '\r') {
      free(buf);
      return p_fail(&p->err, &p->err_offset, FEMU_CEL_ERR_SYNTAX, p->pos);
    }
    if (c == quote) {
      p->pos++;
      femu_slice_t s = arena_dup_slice(&p->rs->arena, buf, blen);
      free(buf);
      if (s.ptr == NULL) return p_fail(&p->err, &p->err_offset, FEMU_CEL_ERR_OOM, start);
      out->kind = TOK_STR;
      out->text = s;
      out->end_pos = p->pos;
      return true;
    }
    if (c == '\\') {
      p->pos++;
      if (p->pos >= p->len) {
        free(buf);
        return p_fail(&p->err, &p->err_offset, FEMU_CEL_ERR_SYNTAX, start);
      }
      uint8_t e = p->src[p->pos++];
      int simple = femu_cel_simple_escape(e);
      uint32_t width = femu_cel_escape_width(e);
      if (simple >= 0) buf[blen++] = (uint8_t)simple;
      else if (width != 0U) {
        uint32_t cp = 0U;
        size_t stop = femu_cel_hex_digits(p->src, p->pos, p->len, width, &cp);
        if (stop != p->pos + width) {
          p->pos = stop;
          free(buf);
          return p_fail(&p->err, &p->err_offset, FEMU_CEL_ERR_SYNTAX, p->pos);
        }
        p->pos = stop;
        /* Both profiles preserve lone surrogates as UTF-16 units in WTF-8 (`ED A0..BF 80..BF`) and pair
         * adjacent high+low surrogates into one supplementary scalar (`parse.rs:667-714`). */
        if (cp > 0x10FFFFU) {
          free(buf);
          return p_fail(&p->err, &p->err_offset, FEMU_CEL_ERR_SYNTAX, p->pos);
        }
        append_wtf8_cp(buf, &blen, cp);
      } else {
        free(buf);
        return p_fail(&p->err, &p->err_offset, FEMU_CEL_ERR_SYNTAX, p->pos - 1U);
      }
      continue;
    }

    size_t w = femu_utf8_step(p->src, p->len, p->pos);
    if (w == 0U) {
      free(buf);
      return p_fail(&p->err, &p->err_offset, FEMU_CEL_ERR_INVALID_UTF8, p->pos);
    }
    memcpy(buf + blen, p->src + p->pos, w);
    blen += w;
    p->pos += w;
  }

  free(buf);
  return p_fail(&p->err, &p->err_offset, FEMU_CEL_ERR_SYNTAX, start);
}

static bool next_token(cel_parser_t *p, cel_tok_t *out) {
  if (!skip_trivia(p)) return false;
  memset(out, 0, sizeof(*out));
  out->start_pos = p->pos;
  parser_line_col(p->src, p->pos, &p->seen_pos, &p->seen_line, &p->seen_col, &out->line, &out->col);
  if (p->pos >= p->len) {
    out->kind = TOK_EOF;
    out->end_pos = p->pos;
    return true;
  }

  size_t start = p->pos;
  uint8_t c = p->src[start];
  if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == '_') {
    size_t end = femu_cel_ident_end(p->src, p->len, start);
    p->pos = end;
    out->kind = TOK_IDENT;
    out->text = femu_slice_from_bytes(p->src + start, end - start);
    out->end_pos = end;
    return true;
  }

  if (c >= '0' && c <= '9') {
    size_t point = start;
    size_t end = femu_cel_number_end(p->src, p->len, start, &point);
    bool is_float = point < end;
    /* Integer literal followed immediately by `.` is a syntax error (`parse.rs:647`) */
    if (!is_float && end < p->len && p->src[end] == '.') {
      return p_fail(&p->err, &p->err_offset, FEMU_CEL_ERR_SYNTAX, end);
    }
    p->pos = end;
    out->text = femu_slice_from_bytes(p->src + start, end - start);
    out->end_pos = end;
    if (is_float) {
      /* `digits '.' digits`, a part of Rust's float grammar: the reference's `text.parse::<f64>()` at any length. */
      double dv = 0.0;
      if (!femu_parse_f64(p->src + start, end - start, &dv)) return p_fail(&p->err, &p->err_offset, FEMU_CEL_ERR_SYNTAX, start);
      out->kind = TOK_FLOAT;
      out->f64_v = dv;
      return true;
    } else {
      uint64_t acc = 0ULL;
      /* At most `-(i64::MIN)` (femu_cel_int_step). */
      if (!femu_cel_decimal_value(p->src, start, end, &acc)) return p_fail(&p->err, &p->err_offset, FEMU_CEL_ERR_SYNTAX, start);
      out->kind = TOK_INT_U64;
      out->u64_v = acc;
      return true;
    }
  }

  if (c == '\'' || c == '"') {
    return lex_string(p, c, out);
  }

  /* `==` `!=` `<=` `>=` `&&` `||` `$(` before one-byte punctuation. */
  size_t pl = femu_cel_punct_len(p->src, p->len, start);
  if (pl != 0U) {
    p->pos = start + pl;
    out->kind = TOK_PUNCT;
    out->text = femu_slice_from_bytes(p->src + start, pl);
    out->end_pos = p->pos;
    return true;
  }

  if (p->report) report_text(p->report, "unexpected character `%.*s`", femu_slice_from_bytes(p->src + start, 1U));
  return p_fail(&p->err, &p->err_offset, FEMU_CEL_ERR_SYNTAX, start);
}

static bool peek_token(cel_parser_t *p, cel_tok_t *out) {
  size_t save = p->pos;
  bool ok = next_token(p, out);
  p->pos = save;
  return ok;
}

static bool expect_punct(cel_parser_t *p, uint8_t symbol) {
  size_t save = p->pos;
  cel_tok_t t;
  if (!next_token(p, &t)) return false;
  if (!tok_is_punct(t.kind, t.text.ptr, t.text.len, symbol)) {
    if (p->report) {
      static const char *const formats[5] = {
          "expected `%c`, found end of input", "expected `%c`, found `%.*s`", "expected `%c`, found identifier `%.*s`",
          "expected `%c`, found string", "expected `%c`, found number"};
      const char *format = formats[femu_cel_found_form((uint32_t)t.kind)];
      int n = snprintf(p->report->message, sizeof p->report->message, format, symbol,
                       (int)t.text.len, t.text.ptr ? (const char *)t.text.ptr : "");
      p->report->complete = femu_cel_printed(n, sizeof p->report->message);
      save = t.start_pos;
    }
    p->pos = save;
    return p_fail(&p->err, &p->err_offset, FEMU_CEL_ERR_SYNTAX, save);
  }
  return true;
}

static cel_ast_expr_t *alloc_expr(cel_parser_t *p, cel_ast_kind_t kind, uint32_t line, uint32_t col, size_t start) {
  cel_ast_expr_t *e = (cel_ast_expr_t *)femu_arena_alloc(&p->rs->arena, sizeof(cel_ast_expr_t));
  if (e == NULL) {
    p_fail(&p->err, &p->err_offset, FEMU_CEL_ERR_OOM, p->pos);
    return NULL;
  }
  memset(e, 0, sizeof(*e));
  e->kind = kind;
  e->line = line;
  e->col = col;
  e->start = (uint32_t)start;
  e->end = (uint32_t)p->pos;
  return e;
}

static cel_ast_expr_t *parse_expr(cel_parser_t *p);

static bool parse_path_segments(cel_parser_t *p,
                                bool header,
                                cel_path_seg_t **out_segs,
                                uint32_t *out_count) {
  if (!skip_trivia(p)) return false;
  if (p->pos >= p->len || p->src[p->pos] != '/') {
    return p_fail(&p->err, &p->err_offset, FEMU_CEL_ERR_SYNTAX, p->pos);
  }

  cel_path_seg_t tmp[128];
  uint32_t cnt = 0U;

  while (p->pos < p->len && p->src[p->pos] == '/') {
    p->pos++; /* consume `/` */
    size_t seg_at = p->pos;
    uint32_t ln = 1U, cl = 1U;
    parser_line_col(p->src, seg_at, &p->seen_pos, &p->seen_line, &p->seen_col, &ln, &cl);

    if (cnt >= 128U) {
      return p_fail(&p->err, &p->err_offset, FEMU_CEL_ERR_MATCH_LIMIT, seg_at);
    }
    memset(&tmp[cnt], 0, sizeof(tmp[cnt]));
    tmp[cnt].line = ln;
    tmp[cnt].col = cl;

    uint32_t shape = femu_cel_seg_shape(p->src, p->len, p->pos);
    if (shape == 0U) {
      if (header) {
        return p_fail(&p->err, &p->err_offset, FEMU_CEL_ERR_SYNTAX, seg_at);
      }
      p->pos += 2U;
      cel_ast_expr_t *be = parse_expr(p);
      if (be == NULL) return false;
      if (!expect_punct(p, ')')) return false;
      tmp[cnt].kind = CEL_PSEG_BINDING;
      tmp[cnt].bind_expr = be;
      cnt++;
    } else if (shape == 1U) {
      if (!header) {
        return p_fail(&p->err, &p->err_offset, FEMU_CEL_ERR_SYNTAX, seg_at);
      }
      p->pos++;
      cel_tok_t id_tok;
      if (!next_token(p, &id_tok) || id_tok.kind != TOK_IDENT) {
        return p_fail(&p->err, &p->err_offset, FEMU_CEL_ERR_SYNTAX, seg_at);
      }
      if (!skip_trivia(p)) return false;
      if (femu_cel_rec_wildcard(p->src, p->len, p->pos)) {
        p->pos += 3U;
        if (!expect_punct(p, '}')) return false;
        tmp[cnt].kind = CEL_PSEG_WILDCARD_REC;
        tmp[cnt].capture_offset = (uint32_t)id_tok.start_pos;
        tmp[cnt].text = arena_dup_slice(&p->rs->arena, id_tok.text.ptr, id_tok.text.len);
      } else {
        if (!expect_punct(p, '}')) return false;
        tmp[cnt].kind = CEL_PSEG_CAPTURE;
        tmp[cnt].text = arena_dup_slice(&p->rs->arena, id_tok.text.ptr, id_tok.text.len);
      }
      if (tmp[cnt].text.ptr == NULL) return p_fail(&p->err, &p->err_offset, FEMU_CEL_ERR_OOM, seg_at);
      cnt++;
    } else {
      size_t end = femu_cel_literal_end(p->src, p->len, p->pos);
      if (end == p->pos) {
        return p_fail(&p->err, &p->err_offset, FEMU_CEL_ERR_SYNTAX, seg_at);
      }
      tmp[cnt].kind = CEL_PSEG_LITERAL;
      tmp[cnt].text = arena_dup_slice(&p->rs->arena, p->src + p->pos, end - p->pos);
      if (tmp[cnt].text.ptr == NULL) return p_fail(&p->err, &p->err_offset, FEMU_CEL_ERR_OOM, seg_at);
      p->pos = end;
      cnt++;
    }
  }

  cel_path_seg_t *arr = (cel_path_seg_t *)femu_arena_alloc(&p->rs->arena, cnt * sizeof(cel_path_seg_t));
  if (arr == NULL) return p_fail(&p->err, &p->err_offset, FEMU_CEL_ERR_OOM, p->pos);
  memcpy(arr, tmp, cnt * sizeof(cel_path_seg_t));
  *out_segs = arr;
  *out_count = cnt;
  return true;
}

/* Normalize WTF-8 by pairing any adjacent high (`0xD800..0xDBFF`) + low (`0xDC00..0xDFFF`) surrogates
 * into a 4-byte UTF-8 character (`value.rs:350` `string_from_pieces`). Returns `false` on OOM. */
static bool cel_normalize_wtf8(femu_slice_t s, femu_arena_t *arena, femu_slice_t *out) {
  if (femu_cel_split_pair_find(s.ptr, s.len) == s.len) {
    *out = s;
    return true;
  }
  uint8_t *buf = (uint8_t *)femu_arena_alloc(arena, s.len);
  if (buf == NULL) return false;
  size_t out_len = femu_cel_pair_units(s.ptr, s.len, buf);
  *out = femu_slice_from_bytes(buf, out_len);
  return true;
}

static int32_t register_precompiled_regex(femu_cel_program_t *rs, femu_slice_t pat) {
  if (rs->regex_count >= rs->regex_cap) {
    uint32_t ncap = femu_cel_doubled_cap(rs->regex_cap, 8U);
    if (ncap == 0U) return -2;
    femu_re2_prog_t *narr = (femu_re2_prog_t *)realloc(rs->regexes, ncap * sizeof(femu_re2_prog_t));
    if (narr == NULL) return -2;
    rs->regexes = narr;
    rs->regex_cap = ncap;
  }
  femu_re2_prog_t prog;
  femu_re2_err_t rerr = femu_re2_compile(pat, &prog);
  if (rerr != FEMU_RE2_OK) {
    return rerr == FEMU_RE2_ERR_OOM ? -2 : -1;
  }
  uint32_t slot = rs->regex_count++;
  rs->regexes[slot] = prog;
  return (int32_t)slot;
}

static cel_ast_expr_t *parse_primary(cel_parser_t *p) {
  if (!skip_trivia(p)) return NULL;
  size_t at = p->pos;
  uint32_t ln = 1U, cl = 1U;
  parser_line_col(p->src, at, &p->seen_pos, &p->seen_line, &p->seen_col, &ln, &cl);

  if (p->pos < p->len && p->src[p->pos] == '/') {
    cel_path_seg_t *segs = NULL;
    uint32_t scnt = 0U;
    if (!parse_path_segments(p, false, &segs, &scnt)) return NULL;
    cel_ast_expr_t *pe = alloc_expr(p, CEL_AST_PATH, ln, cl, at);
    if (pe == NULL) return NULL;
    pe->u.path_v.segs = segs;
    pe->u.path_v.count = scnt;
    return pe;
  }

  cel_tok_t t;
  if (!next_token(p, &t)) return NULL;
  switch (t.kind) {
    case TOK_INT_U64: {
      if (t.u64_v > 9223372036854775807ULL) {
        p_fail(&p->err, &p->err_offset, FEMU_CEL_ERR_SYNTAX, at);
        return NULL;
      }
      cel_ast_expr_t *e = alloc_expr(p, CEL_AST_INT, t.line, t.col, at);
      if (e != NULL) e->u.int_v = (int64_t)t.u64_v;
      return e;
    }
    case TOK_FLOAT: {
      cel_ast_expr_t *e = alloc_expr(p, CEL_AST_FLOAT, t.line, t.col, at);
      if (e != NULL) e->u.float_v = t.f64_v;
      return e;
    }
    case TOK_STR: {
      cel_ast_expr_t *e = alloc_expr(p, CEL_AST_STR, t.line, t.col, at);
      if (e != NULL) e->u.str_v = t.text;
      return e;
    }
    case TOK_IDENT: {
      if (femu_slice_eq(t.text, femu_slice_from_cstr("true")) ||
          femu_slice_eq(t.text, femu_slice_from_cstr("false"))) {
        cel_ast_expr_t *e = alloc_expr(p, CEL_AST_BOOL, t.line, t.col, at);
        if (e != NULL) e->u.bool_v = femu_slice_eq(t.text, femu_slice_from_cstr("true"));
        return e;
      }
      if (femu_slice_eq(t.text, femu_slice_from_cstr("null"))) {
        return alloc_expr(p, CEL_AST_NULL, t.line, t.col, at);
      }
      cel_ast_expr_t *e = alloc_expr(p, CEL_AST_IDENT, t.line, t.col, at);
      if (e != NULL) {
        e->u.str_v = arena_dup_slice(&p->rs->arena, t.text.ptr, t.text.len);
        if (e->u.str_v.ptr == NULL) {
          p_fail(&p->err, &p->err_offset, FEMU_CEL_ERR_OOM, at);
          return NULL;
        }
      }
      return e;
    }
    case TOK_PUNCT: {
      if (tok_is_punct(t.kind, t.text.ptr, t.text.len, '(')) {
        cel_ast_expr_t *inner = parse_expr(p);
        if (inner == NULL) return NULL;
        if (!expect_punct(p, ')')) return NULL;
        inner->parens++;
        return inner;
      }
      if (tok_is_punct(t.kind, t.text.ptr, t.text.len, '[')) {
        cel_ast_expr_t *tmp_items[256];
        uint32_t icnt = 0U;
        cel_tok_t pk;
        if (!peek_token(p, &pk)) return NULL;
        if (!tok_is_punct(pk.kind, pk.text.ptr, pk.text.len, ']')) {
          for (;;) {
            if (icnt >= 256U) {
              p_fail(&p->err, &p->err_offset, FEMU_CEL_ERR_EXPR_TOO_COMPLEX, p->pos);
              return NULL;
            }
            cel_ast_expr_t *it = parse_expr(p);
            if (it == NULL) return NULL;
            tmp_items[icnt++] = it;
            size_t sv = p->pos;
            cel_tok_t sep;
            if (!next_token(p, &sep)) return NULL;
            if (tok_is_punct(sep.kind, sep.text.ptr, sep.text.len, ',')) {
              if (!peek_token(p, &pk)) return NULL;
              if (tok_is_punct(pk.kind, pk.text.ptr, pk.text.len, ']')) break;
              continue;
            }
            p->pos = sv;
            break;
          }
        }
        if (!expect_punct(p, ']')) return NULL;
        cel_ast_expr_t **arr = NULL;
        if (icnt > 0U) {
          arr = (cel_ast_expr_t **)femu_arena_alloc(&p->rs->arena, icnt * sizeof(cel_ast_expr_t *));
          if (arr == NULL) {
            p_fail(&p->err, &p->err_offset, FEMU_CEL_ERR_OOM, at);
            return NULL;
          }
          memcpy(arr, tmp_items, icnt * sizeof(cel_ast_expr_t *));
        }
        cel_ast_expr_t *le = alloc_expr(p, CEL_AST_LIST, t.line, t.col, at);
        if (le == NULL) return NULL;
        le->u.list_v.items = arr;
        le->u.list_v.count = icnt;
        return le;
      }
      if (tok_is_punct(t.kind, t.text.ptr, t.text.len, '{')) {
        cel_ast_kv_t tmp_kv[256];
        uint32_t mcnt = 0U;
        cel_tok_t pk;
        if (!peek_token(p, &pk)) return NULL;
        if (!tok_is_punct(pk.kind, pk.text.ptr, pk.text.len, '}')) {
          for (;;) {
            if (mcnt >= 256U) {
              p_fail(&p->err, &p->err_offset, FEMU_CEL_ERR_EXPR_TOO_COMPLEX, p->pos);
              return NULL;
            }
            cel_tok_t kt;
            if (!next_token(p, &kt) || (kt.kind != TOK_STR && kt.kind != TOK_IDENT) ||
                (kt.kind == TOK_STR && cel_text_has_lone_unit(kt.text.ptr, kt.text.len))) {
              p_fail(&p->err, &p->err_offset, FEMU_CEL_ERR_SYNTAX, at);
              return NULL;
            }
            femu_slice_t kslice = (kt.kind == TOK_STR)
                                      ? kt.text
                                      : arena_dup_slice(&p->rs->arena, kt.text.ptr, kt.text.len);
            if (kslice.ptr == NULL) {
              p_fail(&p->err, &p->err_offset, FEMU_CEL_ERR_OOM, at);
              return NULL;
            }
            if (!expect_punct(p, ':')) return NULL;
            cel_ast_expr_t *ve = parse_expr(p);
            if (ve == NULL) return NULL;
            tmp_kv[mcnt].key = kslice;
            tmp_kv[mcnt].val = ve;
            mcnt++;
            size_t sv = p->pos;
            cel_tok_t sep;
            if (!next_token(p, &sep)) return NULL;
            if (tok_is_punct(sep.kind, sep.text.ptr, sep.text.len, ',')) {
              if (!peek_token(p, &pk)) return NULL;
              if (tok_is_punct(pk.kind, pk.text.ptr, pk.text.len, '}')) break;
              continue;
            }
            p->pos = sv;
            break;
          }
        }
        if (!expect_punct(p, '}')) return NULL;
        cel_ast_kv_t *arr = NULL;
        if (mcnt > 0U) {
          arr = (cel_ast_kv_t *)femu_arena_alloc(&p->rs->arena, mcnt * sizeof(cel_ast_kv_t));
          if (arr == NULL) {
            p_fail(&p->err, &p->err_offset, FEMU_CEL_ERR_OOM, at);
            return NULL;
          }
          memcpy(arr, tmp_kv, mcnt * sizeof(cel_ast_kv_t));
        }
        cel_ast_expr_t *me = alloc_expr(p, CEL_AST_MAP, t.line, t.col, at);
        if (me == NULL) return NULL;
        me->u.map_v.entries = arr;
        me->u.map_v.count = mcnt;
        return me;
      }
      report_text(p->report, "expected expression, found `%.*s`", t.text);
      if (femu_cel_primary_is_semicolon(t.text.ptr, t.text.len)) {
        p->diagnostic = FEMU_CEL_DIAGNOSTIC_SEMICOLON_AS_EXPRESSION;
      }
      p_fail(&p->err, &p->err_offset, FEMU_CEL_ERR_SYNTAX, at);
      return NULL;
    }
    default:
      if (p->report && t.kind == TOK_EOF) {
        report_text(p->report, "%.*s", femu_slice_from_cstr("expected expression, found end of input"));
      }
      p_fail(&p->err, &p->err_offset, FEMU_CEL_ERR_SYNTAX, at);
      return NULL;
  }
}

static cel_ast_expr_t *parse_postfix(cel_parser_t *p) {
  cel_ast_expr_t *e = parse_primary(p);
  if (e == NULL) return NULL;

  uint32_t chain = 0U;
  for (;;) {
    if (++chain > 256U) {
      p_fail(&p->err, &p->err_offset, FEMU_CEL_ERR_EXPR_TOO_COMPLEX, p->pos);
      return NULL;
    }
    size_t save = p->pos;
    cel_tok_t t;
    if (!next_token(p, &t)) return NULL;
    if (tok_is_punct(t.kind, t.text.ptr, t.text.len, '.')) {
      cel_tok_t mt;
      if (!next_token(p, &mt) || mt.kind != TOK_IDENT) {
        p_fail(&p->err, &p->err_offset, FEMU_CEL_ERR_SYNTAX, p->pos);
        return NULL;
      }
      cel_ast_expr_t *m = alloc_expr(p, CEL_AST_MEMBER, e->line, e->col, e->start);
      if (m == NULL) return NULL;
      m->u.member_v.obj = e;
      m->u.member_v.name = arena_dup_slice(&p->rs->arena, mt.text.ptr, mt.text.len);
      if (m->u.member_v.name.ptr == NULL) {
        p_fail(&p->err, &p->err_offset, FEMU_CEL_ERR_OOM, p->pos);
        return NULL;
      }
      e = m;
    } else if (tok_is_punct(t.kind, t.text.ptr, t.text.len, '[')) {
      cel_ast_expr_t *idx = parse_expr(p);
      if (idx == NULL) return NULL;
      size_t after_idx = p->pos;
      cel_tok_t nt;
      if (!next_token(p, &nt)) return NULL;
      if (tok_is_punct(nt.kind, nt.text.ptr, nt.text.len, ':')) {
        cel_ast_expr_t *hi = parse_expr(p);
        if (hi == NULL) return NULL;
        if (!expect_punct(p, ']')) return NULL;
        cel_ast_expr_t *sl = alloc_expr(p, CEL_AST_SLICE, e->line, e->col, e->start);
        if (sl == NULL) return NULL;
        sl->u.slice_v.obj = e;
        sl->u.slice_v.lo = idx;
        sl->u.slice_v.hi = hi;
        e = sl;
      } else {
        p->pos = after_idx;
        if (!expect_punct(p, ']')) return NULL;
        cel_ast_expr_t *ix = alloc_expr(p, CEL_AST_INDEX, e->line, e->col, e->start);
        if (ix == NULL) return NULL;
        ix->u.index_v.obj = e;
        ix->u.index_v.idx = idx;
        e = ix;
      }
    } else if (tok_is_punct(t.kind, t.text.ptr, t.text.len, '(')) {
      cel_ast_expr_t *tmp_args[32];
      uint32_t argc = 0U;
      cel_tok_t pk;
      if (!peek_token(p, &pk)) return NULL;
      if (!tok_is_punct(pk.kind, pk.text.ptr, pk.text.len, ')')) {
        for (;;) {
          if (!femu_cel_arg_room(argc)) {
            p_fail(&p->err, &p->err_offset, FEMU_CEL_ERR_FN_LIMIT, p->pos);
            return NULL;
          }
          cel_ast_expr_t *ae = parse_expr(p);
          if (ae == NULL) return NULL;
          tmp_args[argc++] = ae;
          size_t sv = p->pos;
          cel_tok_t sep;
          if (!next_token(p, &sep)) return NULL;
          if (tok_is_punct(sep.kind, sep.text.ptr, sep.text.len, ',')) continue;
          p->pos = sv;
          break;
        }
      }
      if (!expect_punct(p, ')')) return NULL;

      int32_t regex_slot = -1;
      /* Compile-time literal pattern validation on `.matches("...")` and `.split("...")` */
      bool literal_pattern =
          e->kind == CEL_AST_MEMBER && argc == 1U && tmp_args[0]->kind == CEL_AST_STR && tmp_args[0]->parens == 0U &&
          (femu_slice_eq(e->u.member_v.name, femu_slice_from_cstr("matches")) ||
           femu_slice_eq(e->u.member_v.name, femu_slice_from_cstr("split")));
      if (literal_pattern && cel_text_has_lone_unit(tmp_args[0]->u.str_v.ptr, tmp_args[0]->u.str_v.len)) {
        /* Reference `parse.rs:220-255`: the syntax of a literal holding a lone unit is judged with the unit standing
         * for one character; what the unit means is left to the evaluator in each profile, and a lone unit inside a
         * class is judged only where the pattern is evaluated. */
        femu_re2_prog_t probe;
        femu_re2_err_t perr = femu_re2_compile_wtf8(tmp_args[0]->u.str_v, &probe);
        uint32_t verdict = femu_cel_probe_verdict(perr == FEMU_RE2_OK, perr == FEMU_RE2_ERR_OOM,
                                                  perr == FEMU_RE2_ERR_LONE_IN_CLASS);
        if (perr == FEMU_RE2_OK) femu_re2_destroy(&probe);
        if (verdict == 1U) {
          p_fail(&p->err, &p->err_offset, FEMU_CEL_ERR_OOM, save);
          return NULL;
        } else if (verdict == 2U) {
          if (p->report) {
            report_text(p->report, "Invalid regular expression pattern. Pattern: %.*s.", tmp_args[0]->u.str_v);
          }
          p_fail(&p->err, &p->err_offset, FEMU_CEL_ERR_REGEX_COMPILE, p->report ? e->start : save);
          return NULL;
        }
      } else if (literal_pattern) {
        regex_slot = register_precompiled_regex(p->rs, tmp_args[0]->u.str_v);
        uint32_t verdict = femu_cel_slot_verdict(regex_slot);
        if (verdict == 1U) {
          p_fail(&p->err, &p->err_offset, FEMU_CEL_ERR_OOM, save);
          return NULL;
        }
        if (verdict == 2U) {
          if (p->report) {
            report_text(p->report, "Invalid regular expression pattern. Pattern: %.*s.", tmp_args[0]->u.str_v);
          }
          p_fail(&p->err, &p->err_offset, FEMU_CEL_ERR_REGEX_COMPILE, p->report ? e->start : save);
          return NULL;
        }
      }

      cel_ast_expr_t **arr = NULL;
      if (argc > 0U) {
        arr = (cel_ast_expr_t **)femu_arena_alloc(&p->rs->arena, argc * sizeof(cel_ast_expr_t *));
        if (arr == NULL) {
          p_fail(&p->err, &p->err_offset, FEMU_CEL_ERR_OOM, save);
          return NULL;
        }
        memcpy(arr, tmp_args, argc * sizeof(cel_ast_expr_t *));
      }
      cel_ast_expr_t *ce = alloc_expr(p, CEL_AST_CALL, e->line, e->col, e->start);
      if (ce == NULL) return NULL;
      ce->u.call_v.callee = e;
      ce->u.call_v.args = arr;
      ce->u.call_v.argc = argc;
      ce->u.call_v.regex_slot = regex_slot;
      e = ce;
    } else {
      p->pos = save;
      return e;
    }
  }
}

static cel_ast_expr_t *parse_unary(cel_parser_t *p) {
  if (!skip_trivia(p)) return NULL;
  size_t save = p->pos;
  cel_tok_t t;
  if (!next_token(p, &t)) return NULL;
  if (tok_is_punct(t.kind, t.text.ptr, t.text.len, '!')) {
    if (!femu_cel_nest_ok(++p->expr_depth)) {
      p_fail(&p->err, &p->err_offset, FEMU_CEL_ERR_EXPR_TOO_COMPLEX, save);
      return NULL;
    }
    cel_ast_expr_t *sub = parse_unary(p);
    p->expr_depth--;
    if (sub == NULL) return NULL;
    cel_ast_expr_t *u = alloc_expr(p, CEL_AST_UNARY_NOT, t.line, t.col, save);
    if (u != NULL) u->u.unary_v = sub;
    return u;
  }
  if (tok_is_punct(t.kind, t.text.ptr, t.text.len, '-')) {
    /* Fold exact `-9223372036854775808` (`parse.rs:1228`) */
    cel_tok_t pk;
    if (!peek_token(p, &pk)) return NULL;
    if (femu_cel_min_int_literal((uint32_t)pk.kind, pk.u64_v)) {
      (void)next_token(p, &pk);
      cel_ast_expr_t *lit = alloc_expr(p, CEL_AST_INT, t.line, t.col, save);
      if (lit != NULL) lit->u.int_v = (-9223372036854775807LL - 1LL);
      return lit;
    }
    if (!femu_cel_nest_ok(++p->expr_depth)) {
      p_fail(&p->err, &p->err_offset, FEMU_CEL_ERR_EXPR_TOO_COMPLEX, save);
      return NULL;
    }
    cel_ast_expr_t *sub = parse_unary(p);
    p->expr_depth--;
    if (sub == NULL) return NULL;
    cel_ast_expr_t *u = alloc_expr(p, CEL_AST_UNARY_NEG, t.line, t.col, save);
    if (u != NULL) u->u.unary_v = sub;
    return u;
  }
  p->pos = save;
  return parse_postfix(p);
}

static cel_ast_expr_t *parse_binary(cel_parser_t *p, uint32_t level) {
  if (level >= 6U) {
    return parse_unary(p);
  }
  cel_ast_expr_t *left = parse_binary(p, level + 1U);
  if (left == NULL) return NULL;

  uint32_t chain = 1U;
  for (;;) {
    size_t save = p->pos;
    cel_tok_t t;
    if (!next_token(p, &t)) return NULL;

    uint8_t b0 = t.text.len > 0U ? t.text.ptr[0] : 0U;
    uint8_t b1 = t.text.len > 1U ? t.text.ptr[1] : 0U;
    uint32_t code = femu_cel_binop_at(level, t.kind == TOK_PUNCT, t.kind == TOK_IDENT, t.text.len, b0, b1);
    if (code == 15U) {
      size_t type_at = p->pos;
      cel_tok_t tt;
      if (!next_token(p, &tt) || tt.kind != TOK_IDENT) {
        p_fail(&p->err, &p->err_offset, FEMU_CEL_ERR_SYNTAX, type_at);
        return NULL;
      }
      uint32_t type_code = femu_cel_is_type_code(tt.text.ptr, tt.text.len);
      if (type_code == 13U) {
        p_fail(&p->err, &p->err_offset, FEMU_CEL_ERR_SYNTAX, type_at);
        return NULL;
      }
      cel_ast_expr_t *ie = alloc_expr(p, CEL_AST_IS, left->line, left->col, left->start);
      if (ie == NULL) return NULL;
      ie->u.is_v.expr = left;
      ie->u.is_v.is_type = (cel_is_type_t)type_code;
      left = ie;
      continue;
    }
    bool has_op = code != 0U;
    cel_binop_t bop = has_op ? (cel_binop_t)(code - 1U) : CEL_BOP_OR;

    if (!has_op) {
      p->pos = save;
      return left;
    }
    if (!femu_cel_chain_ok(++chain)) {
      p_fail(&p->err, &p->err_offset, FEMU_CEL_ERR_EXPR_TOO_COMPLEX, save);
      return NULL;
    }
    cel_ast_expr_t *right = parse_binary(p, level + 1U);
    if (right == NULL) return NULL;
    cel_ast_expr_t *be = alloc_expr(p, CEL_AST_BINOP, left->line, left->col, left->start);
    if (be == NULL) return NULL;
    be->u.bin_v.op = bop;
    be->u.bin_v.lhs = left;
    be->u.bin_v.rhs = right;
    left = be;
  }
}

static cel_ast_expr_t *parse_expr(cel_parser_t *p) {
  if (!femu_cel_nest_ok(++p->expr_depth)) {
    p_fail(&p->err, &p->err_offset, FEMU_CEL_ERR_EXPR_TOO_COMPLEX, p->pos);
    return NULL;
  }
  cel_ast_expr_t *cond = parse_binary(p, 0U);
  if (cond == NULL) {
    p->expr_depth--;
    return NULL;
  }
  size_t save = p->pos;
  cel_tok_t t;
  if (!next_token(p, &t)) {
    p->expr_depth--;
    return NULL;
  }
  if (tok_is_punct(t.kind, t.text.ptr, t.text.len, '?')) {
    cel_ast_expr_t *te = parse_expr(p);
    if (te == NULL || !expect_punct(p, ':')) {
      p->expr_depth--;
      return NULL;
    }
    cel_ast_expr_t *ee = parse_expr(p);
    p->expr_depth--;
    if (ee == NULL) return NULL;
    cel_ast_expr_t *tern = alloc_expr(p, CEL_AST_TERNARY, cond->line, cond->col, cond->start);
    if (tern == NULL) return NULL;
    tern->u.tern_v.cond = cond;
    tern->u.tern_v.then_e = te;
    tern->u.tern_v.else_e = ee;
    return tern;
  }
  p->pos = save;
  p->expr_depth--;
  return cond;
}

/* Measure `compiled_depth` matching `fireemu_core_rules::parse::compiled_depth` (`<= 99`) */
/* The walk gathers the children's depths; femu_cel_node_depth decides the node's own. */
static uint32_t ast_compiled_depth(const cel_ast_expr_t *e) {
  if (e == NULL) return 0U;
  uint32_t children = 0U; /* the deepest child: the arguments of a call */
  uint32_t callee = 0U;
  switch (e->kind) {
    case CEL_AST_NULL:
    case CEL_AST_BOOL:
    case CEL_AST_INT:
    case CEL_AST_FLOAT:
    case CEL_AST_STR:
    case CEL_AST_IDENT:
      break;
    case CEL_AST_MEMBER:
      children = ast_compiled_depth(e->u.member_v.obj);
      break;
    case CEL_AST_INDEX:
      children = femu_cel_deeper(ast_compiled_depth(e->u.index_v.obj), ast_compiled_depth(e->u.index_v.idx));
      break;
    case CEL_AST_SLICE:
      children = femu_cel_deeper(femu_cel_deeper(ast_compiled_depth(e->u.slice_v.obj), ast_compiled_depth(e->u.slice_v.lo)),
                                 ast_compiled_depth(e->u.slice_v.hi));
      break;
    case CEL_AST_CALL:
      callee = ast_compiled_depth(e->u.call_v.callee);
      for (uint32_t i = 0U; i < e->u.call_v.argc; i++) children = femu_cel_deeper(children, ast_compiled_depth(e->u.call_v.args[i]));
      break;
    case CEL_AST_UNARY_NOT:
    case CEL_AST_UNARY_NEG:
      children = ast_compiled_depth(e->u.unary_v);
      break;
    case CEL_AST_IS:
      children = ast_compiled_depth(e->u.is_v.expr);
      break;
    case CEL_AST_BINOP:
      children = femu_cel_deeper(ast_compiled_depth(e->u.bin_v.lhs), ast_compiled_depth(e->u.bin_v.rhs));
      break;
    case CEL_AST_TERNARY:
      children = femu_cel_deeper(femu_cel_deeper(ast_compiled_depth(e->u.tern_v.cond), ast_compiled_depth(e->u.tern_v.then_e)),
                                 ast_compiled_depth(e->u.tern_v.else_e));
      break;
    case CEL_AST_LIST:
      for (uint32_t i = 0U; i < e->u.list_v.count; i++) children = femu_cel_deeper(children, ast_compiled_depth(e->u.list_v.items[i]));
      break;
    case CEL_AST_MAP:
      for (uint32_t i = 0U; i < e->u.map_v.count; i++) {
        children = femu_cel_deeper(children, ast_compiled_depth(e->u.map_v.entries[i].val));
      }
      break;
    case CEL_AST_PATH:
      for (uint32_t i = 0U; i < e->u.path_v.count; i++) {
        if (e->u.path_v.segs[i].kind == CEL_PSEG_BINDING) {
          children = femu_cel_deeper(children, ast_compiled_depth(e->u.path_v.segs[i].bind_expr));
        }
      }
      break;
  }
  return femu_cel_node_depth((uint32_t)e->kind, children, callee, e->parens);
}

/* Records entry `id` under `hash`; a failed growth turns the index off (lookups then walk the entries). */
static void cel_index_add(cel_index_t *ix, uint64_t hash, uint32_t id) {
  if (ix->off) return;
  uint64_t cap = 0U;
  uint32_t room = femu_key_index_room(ix->count, ix->cap, &cap);
  if (room == 2U || id == UINT32_MAX) {
    ix->off = true;
    return;
  }
  if (room == 1U) {
    if (cap > SIZE_MAX / sizeof(cel_index_slot_t)) {
      ix->off = true;
      return;
    }
    cel_index_slot_t *grown = (cel_index_slot_t *)calloc((size_t)cap, sizeof(cel_index_slot_t));
    if (grown == NULL) {
      ix->off = true;
      return;
    }
    for (uint64_t i = 0U; i < ix->cap; i++) {
      if (ix->slots[i].id1 != 0U) (void)cel_index_place(grown, (size_t)cap, ix->slots[i]);
    }
    free(ix->slots);
    ix->slots = grown;
    ix->cap = cap;
  }
  (void)cel_index_place(ix->slots, (size_t)ix->cap, (cel_index_slot_t){hash, id + 1U});
  ix->count++;
}

static void cel_index_free(cel_index_t *ix) {
  free(ix->slots);
  *ix = (cel_index_t){0};
}

/* The function named `name` declared directly in scope `scope_id`, or -1. Names are unique within a scope (a second
 * declaration is refused), so this is the first such function in declaration order. */
static int32_t fn_in_scope(const femu_cel_program_t *rs, uint32_t scope_id, femu_slice_t name) {
  const cel_index_t *ix = &rs->fn_index;
  if (ix->off) {
    for (uint32_t i = 0U; i < rs->fn_count; i++) {
      if (rs->fns[i].scope_id == scope_id && femu_slice_eq(rs->fns[i].name, name)) return (int32_t)i;
    }
    return -1;
  }
  if (ix->cap == 0U) return -1;
  uint64_t hash = fn_key_hash(scope_id, name.ptr, name.len);
  for (uint64_t step = 0U; step < ix->cap; step++) {
    const cel_index_slot_t *slot = &ix->slots[femu_key_index_slot(hash, step, ix->cap)];
    if (slot->id1 == 0U) return -1;
    const cel_fn_compiled_t *fn = &rs->fns[slot->id1 - 1U];
    if (slot->hash == hash && fn->scope_id == scope_id && femu_slice_eq(fn->name, name)) return (int32_t)(slot->id1 - 1U);
  }
  return -1;
}

static uint32_t alloc_scope(femu_cel_program_t *rs, uint32_t parent, uint32_t cap_bind_count) {
  if (rs->scope_count == rs->scope_cap) {
    uint32_t cap = femu_cel_grown_cap(rs->scope_cap);
    if (cap <= rs->scope_cap) return UINT32_MAX;
    cel_scope_info_t *ns = (cel_scope_info_t *)realloc(rs->scopes, (size_t)cap * sizeof(cel_scope_info_t));
    if (ns == NULL) return UINT32_MAX;
    rs->scopes = ns;
    rs->scope_cap = cap;
  }
  uint32_t id = rs->scope_count++;
  rs->scopes[id].captures_database = parent != UINT32_MAX && rs->scopes[parent].captures_database;
  rs->scopes[id].parent_scope_id = parent;
  rs->scopes[id].cap_bind_count = cap_bind_count;
  return id;
}

static int32_t resolve_fn_in_scope(const femu_cel_program_t *rs,
                                   uint32_t scope_id,
                                   femu_slice_t name) {
  uint32_t cur = scope_id;
  while (cur != UINT32_MAX && cur < rs->scope_count) {
    int32_t found = fn_in_scope(rs, cur, name);
    if (found >= 0) return found;
    cur = rs->scopes[cur].parent_scope_id;
  }
  return -1;
}

static bool parse_function_decl(cel_parser_t *p, uint32_t scope_id) {
  size_t fn_at = p->pos;
  cel_tok_t nt;
  if (!next_token(p, &nt) || nt.kind != TOK_IDENT) {
    return p_fail(&p->err, &p->err_offset, FEMU_CEL_ERR_SYNTAX, fn_at);
  }
  femu_slice_t fname = arena_dup_slice(&p->rs->arena, nt.text.ptr, nt.text.len);
  if (fname.ptr == NULL) return p_fail(&p->err, &p->err_offset, FEMU_CEL_ERR_OOM, fn_at);

  /* Duplicate function in the same lexical scope is a compile error (`parse.rs:477`) */
  if (fn_in_scope(p->rs, scope_id, fname) >= 0) return p_fail(&p->err, &p->err_offset, FEMU_CEL_ERR_DUPLICATE_FN, fn_at);

  if (!expect_punct(p, '(')) return false;
  femu_slice_t params[FEMU_CEL_MAX_FN_ARGS];
  uint32_t pcnt = 0U;
  cel_tok_t pk;
  if (!peek_token(p, &pk)) return false;
  if (!tok_is_punct(pk.kind, pk.text.ptr, pk.text.len, ')')) {
    for (;;) {
      cel_tok_t pt;
      if (!next_token(p, &pt) || pt.kind != TOK_IDENT) {
        return p_fail(&p->err, &p->err_offset, FEMU_CEL_ERR_SYNTAX, p->pos);
      }
      if (pcnt >= FEMU_CEL_MAX_FN_ARGS) {
        return p_fail(&p->err, &p->err_offset, FEMU_CEL_ERR_FN_LIMIT, p->pos);
      }
      params[pcnt] = arena_dup_slice(&p->rs->arena, pt.text.ptr, pt.text.len);
      if (params[pcnt].ptr == NULL) return p_fail(&p->err, &p->err_offset, FEMU_CEL_ERR_OOM, p->pos);
      pcnt++;
      size_t sv = p->pos;
      cel_tok_t sep;
      if (!next_token(p, &sep)) return false;
      if (tok_is_punct(sep.kind, sep.text.ptr, sep.text.len, ',')) continue;
      p->pos = sv;
      break;
    }
  }
  if (!expect_punct(p, ')')) return false;
  if (!expect_punct(p, '{')) return false;

  femu_slice_t let_names[FEMU_CEL_MAX_LET_BINDINGS];
  cel_ast_expr_t *let_asts[FEMU_CEL_MAX_LET_BINDINGS];
  uint32_t lcnt = 0U;
  cel_ast_expr_t *body_ast = NULL;

  for (;;) {
    size_t st_at = p->pos;
    cel_tok_t kw;
    if (!next_token(p, &kw)) return false;
    if (tok_is_ident(kw.kind, kw.text.ptr, kw.text.len, CEL_LITERAL_BYTES("let"))) {
      if (lcnt >= FEMU_CEL_MAX_LET_BINDINGS) {
        return p_fail(&p->err, &p->err_offset, FEMU_CEL_ERR_FN_LIMIT, st_at);
      }
      cel_tok_t lt;
      if (!next_token(p, &lt) || lt.kind != TOK_IDENT) {
        return p_fail(&p->err, &p->err_offset, FEMU_CEL_ERR_SYNTAX, p->pos);
      }
      if (!expect_punct(p, '=')) return false;
      cel_ast_expr_t *le = parse_expr(p);
      if (le == NULL) return false;
      if (ast_compiled_depth(le) > FEMU_CEL_MAX_EXPR_DEPTH) {
        return p_fail(&p->err, &p->err_offset, FEMU_CEL_ERR_EXPR_TOO_COMPLEX, st_at);
      }
      if (!expect_punct(p, ';')) return false;
      let_names[lcnt] = arena_dup_slice(&p->rs->arena, lt.text.ptr, lt.text.len);
      if (let_names[lcnt].ptr == NULL) return p_fail(&p->err, &p->err_offset, FEMU_CEL_ERR_OOM, st_at);
      let_asts[lcnt] = le;
      lcnt++;
    } else if (tok_is_ident(kw.kind, kw.text.ptr, kw.text.len, CEL_LITERAL_BYTES("return"))) {
      body_ast = parse_expr(p);
      if (body_ast == NULL) return false;
      if (ast_compiled_depth(body_ast) > FEMU_CEL_MAX_EXPR_DEPTH) {
        return p_fail(&p->err, &p->err_offset, FEMU_CEL_ERR_EXPR_TOO_COMPLEX, st_at);
      }
      size_t sv = p->pos;
      cel_tok_t semi;
      if (!next_token(p, &semi)) return false;
      if (!tok_is_punct(semi.kind, semi.text.ptr, semi.text.len, ';')) p->pos = sv;
      if (!expect_punct(p, '}')) return false;
      break;
    } else {
      return p_fail(&p->err, &p->err_offset, FEMU_CEL_ERR_SYNTAX, st_at);
    }
  }

  if (p->rs->fn_count == p->rs->fn_cap) {
    uint32_t cap = femu_cel_grown_cap(p->rs->fn_cap);
    if (cap <= p->rs->fn_cap) return p_fail(&p->err, &p->err_offset, FEMU_CEL_ERR_OOM, fn_at);
    cel_fn_compiled_t *nf = (cel_fn_compiled_t *)realloc(p->rs->fns, (size_t)cap * sizeof(cel_fn_compiled_t));
    if (nf == NULL) return p_fail(&p->err, &p->err_offset, FEMU_CEL_ERR_OOM, fn_at);
    p->rs->fns = nf;
    p->rs->fn_cap = cap;
  }
  cel_index_add(&p->rs->fn_index, fn_key_hash(scope_id, fname.ptr, fname.len), p->rs->fn_count);
  cel_fn_compiled_t *fn = &p->rs->fns[p->rs->fn_count++];
  memset(fn, 0, sizeof(*fn));
  fn->declaration = femu_cel_function_start(fn_at);
  fn->name = fname;
  fn->scope_id = scope_id;
  fn->param_count = pcnt;
  for (uint32_t i = 0U; i < pcnt; i++) {
    fn->params[i] = params[i];
    fn->database_param |= femu_slice_eq(params[i], femu_slice_from_cstr("database"));
  }
  fn->let_count = lcnt;
  for (uint32_t i = 0U; i < lcnt; i++) {
    fn->lets[i].name = let_names[i];
    fn->let_asts[i] = let_asts[i];
  }
  fn->body_ast = body_ast;
  fn->line = nt.line;
  fn->col = nt.col;
  return true;
}

static bool parse_allow_stmt(cel_parser_t *p, cel_allow_compiled_t *out) {
  memset(out, 0, sizeof(*out));
  uint8_t mask = 0U;
  for (;;) {
    cel_tok_t mt;
    if (!next_token(p, &mt) || mt.kind != TOK_IDENT) {
      return p_fail(&p->err, &p->err_offset, FEMU_CEL_ERR_SYNTAX, p->pos);
    }
    mask |= femu_cel_method_mask(mt.text.ptr, mt.text.len);
    size_t sv = p->pos;
    cel_tok_t sep;
    if (!next_token(p, &sep)) return false;
    if (tok_is_punct(sep.kind, sep.text.ptr, sep.text.len, ',')) continue;
    p->pos = sv;
    break;
  }
  out->method_mask = mask;

  size_t sv = p->pos;
  cel_tok_t col_tok;
  if (!next_token(p, &col_tok)) return false;
  if (tok_is_punct(col_tok.kind, col_tok.text.ptr, col_tok.text.len, ':')) {
    cel_tok_t if_tok;
    if (!next_token(p, &if_tok) || !tok_is_ident(if_tok.kind, if_tok.text.ptr, if_tok.text.len, CEL_LITERAL_BYTES("if"))) {
      return p_fail(&p->err, &p->err_offset, FEMU_CEL_ERR_SYNTAX, p->pos);
    }
    cel_ast_expr_t *ce = parse_expr(p);
    if (ce == NULL) return false;
    if (ast_compiled_depth(ce) > FEMU_CEL_MAX_EXPR_DEPTH) {
      return p_fail(&p->err, &p->err_offset, FEMU_CEL_ERR_EXPR_TOO_COMPLEX, sv);
    }
    out->unconditional = false;
    out->cond_ast = ce;
  } else {
    p->pos = sv;
    out->unconditional = true;
  }

  sv = p->pos;
  cel_tok_t semi;
  if (!next_token(p, &semi)) return false;
  if (!tok_is_punct(semi.kind, semi.text.ptr, semi.text.len, ';')) p->pos = sv;
  return true;
}

/* Makes room for one more element in a body's statement list. The reference collects the `match` and `allow`
 * statements of a body, and the `match` statements of a service, without a bound (`fireemu-core-rules/src/parse.rs`,
 * `body` and `parse`); the source size is the limit. The list doubles inside the ruleset's arena, so the abandoned
 * copies stay below the size of the final one. */
static bool grow_stmt_list(femu_arena_t *arena, void **items, uint32_t *cap, uint32_t count, size_t elem_size) {
  if (count < *cap) return true;
  uint32_t new_cap = femu_cel_grown_cap(*cap);
  void *grown = femu_arena_alloc(arena, (size_t)new_cap * elem_size);
  if (grown == NULL) return false;
  if (count > 0U) memcpy(grown, *items, (size_t)count * elem_size);
  *items = grown;
  *cap = new_cap;
  return true;
}

static bool parse_match_block(cel_parser_t *p,
                              uint32_t parent_scope_id,
                              uint32_t match_depth,
                              uint32_t acc_segs,
                              uint32_t acc_caps,
                              cel_match_block_t *out) {
  size_t m_at = p->pos;
  memset(out, 0, sizeof(*out));
  parser_line_col(p->src, m_at, &p->seen_pos, &p->seen_line, &p->seen_col, &out->line, &out->col);

  cel_path_seg_t *segs = NULL;
  uint32_t scnt = 0U;
  if (!parse_path_segments(p, true, &segs, &scnt)) return false;

  const cel_path_seg_t *first = NULL, *second = NULL;
  uint32_t own_caps = 0U;
  for (uint32_t i = 0U; i < scnt; i++) {
    if (segs[i].kind == CEL_PSEG_CAPTURE) own_caps++;
    else if (segs[i].kind == CEL_PSEG_WILDCARD_REC) {
      own_caps++;
      if (!first) first = &segs[i];
      else if (!second) second = &segs[i];
    }
  }
  if (second || (first && p->rs->rules_version != 2U && first != &segs[scnt - 1U])) {
    if (p->report) {
      p->report->stage = "static";
      m_at = (second ? second : first)->capture_offset;
      report_text(p->report, "%.*s", femu_slice_from_cstr(second ?
          "a match may contain at most one recursive wildcard" :
          "in rules_version 1 a recursive wildcard must be the final path segment"));
    }
    return p_fail(&p->err, &p->err_offset, FEMU_CEL_ERR_SYNTAX, m_at);
  }

  uint32_t new_depth = match_depth + 1U;
  uint32_t new_segs = acc_segs + scnt;
  uint32_t new_caps = acc_caps + own_caps;
  if (!femu_cel_rules_limits_valid(0ULL, 0U, new_depth, new_segs, new_caps, 0U, 0U, 0U)) {
    return p_fail(&p->err, &p->err_offset, FEMU_CEL_ERR_MATCH_LIMIT, m_at);
  }

  uint32_t my_scope = alloc_scope(p->rs, parent_scope_id, new_caps);
  if (my_scope == UINT32_MAX) return p_fail(&p->err, &p->err_offset, FEMU_CEL_ERR_OOM, m_at);

  for (uint32_t i = 0U; i < scnt; i++) {
    if ((segs[i].kind == CEL_PSEG_CAPTURE || segs[i].kind == CEL_PSEG_WILDCARD_REC) &&
        femu_slice_eq(segs[i].text, femu_slice_from_cstr("database"))) p->rs->scopes[my_scope].captures_database = true;
  }

  if (!expect_punct(p, '{')) return false;

  cel_allow_compiled_t *allows = NULL;
  uint32_t acnt = 0U, acap = 0U;
  cel_match_block_t *children = NULL;
  uint32_t ccnt = 0U, ccap = 0U;

  for (;;) {
    size_t it_at = p->pos;
    cel_tok_t t;
    if (!next_token(p, &t)) return false;
    if (tok_is_punct(t.kind, t.text.ptr, t.text.len, '}')) break;
    if (tok_is_ident(t.kind, t.text.ptr, t.text.len, CEL_LITERAL_BYTES("allow"))) {
      if (!grow_stmt_list(&p->rs->arena, (void **)&allows, &acap, acnt, sizeof(*allows))) return p_fail(&p->err, &p->err_offset, FEMU_CEL_ERR_OOM, it_at);
      if (!parse_allow_stmt(p, &allows[acnt])) return false;
      acnt++;
    } else if (tok_is_ident(t.kind, t.text.ptr, t.text.len, CEL_LITERAL_BYTES("function"))) {
      if (!parse_function_decl(p, my_scope)) return false;
    } else if (tok_is_ident(t.kind, t.text.ptr, t.text.len, CEL_LITERAL_BYTES("match"))) {
      if (!grow_stmt_list(&p->rs->arena, (void **)&children, &ccap, ccnt, sizeof(*children))) return p_fail(&p->err, &p->err_offset, FEMU_CEL_ERR_OOM, it_at);
      if (!parse_match_block(p, my_scope, new_depth, new_segs, new_caps, &children[ccnt])) {
        return false;
      }
      ccnt++;
    } else {
      if (p->report && t.kind == TOK_EOF) {
        report_text(p->report, "%.*s", femu_slice_from_cstr("expected `}` before end of input"));
        it_at = p->pos;
      }
      return p_fail(&p->err, &p->err_offset, FEMU_CEL_ERR_SYNTAX, it_at);
    }
  }

  out->scope_id = my_scope;
  out->parent_scope_id = parent_scope_id;
  out->path = segs;
  out->path_len = scnt;
  out->allow_count = acnt;
  out->allows = allows;
  out->child_count = ccnt;
  out->children = children;
  return true;
}

/* --- Call-Graph Cycle (`RULES-RECURSION = 0`) & Call-Depth (`<= 20`) Checker --- */

/* Where collect_fn_edges puts the functions an expression calls: `mark[target]` is set once per target, and when
 * `listed` the target is also appended to `list` (in the order first called). */
typedef struct {
  uint8_t *mark;
  bool listed;
  uint32_t *list;
  uint32_t count, cap;
  bool oom;
} cel_edge_sink_t;

static void edge_sink_add(cel_edge_sink_t *sink, uint32_t target) {
  if (sink->mark[target] != 0U) return;
  sink->mark[target] = 1U;
  if (!sink->listed) return;
  if (sink->count == sink->cap) {
    uint32_t cap = femu_cel_grown_cap(sink->cap);
    uint32_t *grown = cap > sink->cap ? (uint32_t *)realloc(sink->list, (size_t)cap * sizeof(uint32_t)) : NULL;
    if (grown == NULL) {
      sink->oom = true;
      return;
    }
    sink->list = grown;
    sink->cap = cap;
  }
  sink->list[sink->count++] = target;
}

static void collect_fn_edges(const femu_cel_program_t *rs,
                             uint32_t scope_id,
                             const cel_ast_expr_t *e,
                             cel_edge_sink_t *sink,
                             bool *arity_err) {
  if (e == NULL) return;
  switch (e->kind) {
    case CEL_AST_CALL: {
      if (e->u.call_v.callee->kind == CEL_AST_IDENT) {
        int32_t target = resolve_fn_in_scope(rs, scope_id, e->u.call_v.callee->u.str_v);
        if (femu_cel_resolved(target)) {
          if (femu_cel_arity_over(e->u.call_v.argc)) {
            *arity_err = true;
          }
          if (sink != NULL) edge_sink_add(sink, (uint32_t)target);
        }
      } else {
        collect_fn_edges(rs, scope_id, e->u.call_v.callee, sink, arity_err);
      }
      for (uint32_t i = 0U; i < e->u.call_v.argc; i++) {
        collect_fn_edges(rs, scope_id, e->u.call_v.args[i], sink, arity_err);
      }
      break;
    }
    case CEL_AST_MEMBER:
      collect_fn_edges(rs, scope_id, e->u.member_v.obj, sink, arity_err);
      break;
    case CEL_AST_INDEX:
      collect_fn_edges(rs, scope_id, e->u.index_v.obj, sink, arity_err);
      collect_fn_edges(rs, scope_id, e->u.index_v.idx, sink, arity_err);
      break;
    case CEL_AST_SLICE:
      collect_fn_edges(rs, scope_id, e->u.slice_v.obj, sink, arity_err);
      collect_fn_edges(rs, scope_id, e->u.slice_v.lo, sink, arity_err);
      collect_fn_edges(rs, scope_id, e->u.slice_v.hi, sink, arity_err);
      break;
    case CEL_AST_UNARY_NOT:
    case CEL_AST_UNARY_NEG:
      collect_fn_edges(rs, scope_id, e->u.unary_v, sink, arity_err);
      break;
    case CEL_AST_IS:
      collect_fn_edges(rs, scope_id, e->u.is_v.expr, sink, arity_err);
      break;
    case CEL_AST_BINOP:
      collect_fn_edges(rs, scope_id, e->u.bin_v.lhs, sink, arity_err);
      collect_fn_edges(rs, scope_id, e->u.bin_v.rhs, sink, arity_err);
      break;
    case CEL_AST_TERNARY:
      collect_fn_edges(rs, scope_id, e->u.tern_v.cond, sink, arity_err);
      collect_fn_edges(rs, scope_id, e->u.tern_v.then_e, sink, arity_err);
      collect_fn_edges(rs, scope_id, e->u.tern_v.else_e, sink, arity_err);
      break;
    case CEL_AST_LIST:
      for (uint32_t i = 0U; i < e->u.list_v.count; i++) {
        collect_fn_edges(rs, scope_id, e->u.list_v.items[i], sink, arity_err);
      }
      break;
    case CEL_AST_MAP:
      for (uint32_t i = 0U; i < e->u.map_v.count; i++) {
        collect_fn_edges(rs, scope_id, e->u.map_v.entries[i].val, sink, arity_err);
      }
      break;
    case CEL_AST_PATH:
      for (uint32_t i = 0U; i < e->u.path_v.count; i++) {
        if (e->u.path_v.segs[i].kind == CEL_PSEG_BINDING) {
          collect_fn_edges(rs, scope_id, e->u.path_v.segs[i].bind_expr, sink, arity_err);
        }
      }
      break;
    default:
      break;
  }
}

/* Visit the callees targets[first[u] .. first[u + 1]) in declaration order. While a vertex is on the
 * component stack its memo is the lowest active position it reaches. Once closed its memo is the longest
 * chain starting there if the graph is acyclic. Depths are never consulted for a verdict if any cycle exists. */
static void dfs_call_graph(uint32_t u,
                           const uint32_t *first, const uint32_t *targets, uint8_t *color,
                           uint32_t *memo, uint32_t *pending, uint32_t *top, uint32_t *cycle) {
  uint32_t base = *top;
  pending[base] = u;
  *top = base + 1U;
  color[u] = 1U;
  memo[u] = base;
  uint32_t low = base, best = 1U;
  bool self = false;
  for (uint32_t k = first[u]; k < first[u + 1U]; k++) {
    uint32_t v = targets[k];
    if (v == u) self = true;
    if (color[v] == 0U) dfs_call_graph(v, first, targets, color, memo, pending, top, cycle);
    if (femu_cel_visit(color[v]) == 1U) {
      if (memo[v] < low) low = memo[v];
    } else {
      best = femu_cel_deeper(best, 1U + memo[v]);
    }
  }
  if (low < base) {
    memo[u] = low;
    return;
  }
  *cycle = femu_cel_close_component(pending, base, *top, self, best, color, memo, *cycle);
  *top = base;
}

static int cel_u32_cmp(const void *lhs, const void *rhs)
  _ghost_arg(uint32_t left)
  _ghost_arg(uint32_t right)
  _preserves(_inline_pulse(uint32_t_pts_to $(lhs) 0.5R $(left)))
  _preserves(_inline_pulse(uint32_t_pts_to $(rhs) 0.5R $(right)))
  _ensures(return == (left < right ? -1 : (left > right ? 1 : 0)))
{
  uint32_t a = *(const uint32_t *)lhs, b = *(const uint32_t *)rhs;
  return a < b ? -1 : (a > b ? 1 : 0);
}

/* Marks in `roots` every function an `allow` condition of `blocks` (or of a nested block)
 * calls directly. */
static void collect_condition_roots(const femu_cel_program_t *rs,
                                    const cel_match_block_t *blocks,
                                    uint32_t count,
                                    cel_edge_sink_t *roots) {
  for (uint32_t i = 0U; i < count; i++) {
    const cel_match_block_t *mb = &blocks[i];
    for (uint32_t a = 0U; a < mb->allow_count; a++) {
      if (!mb->allows[a].unconditional) {
        bool ignored_arity = false;
        collect_fn_edges(rs, mb->scope_id, mb->allows[a].cond_ast, roots, &ignored_arity);
      }
    }
    collect_condition_roots(rs, mb->children, mb->child_count, roots);
  }
}

static femu_cel_err_t verify_call_graph(const femu_cel_program_t *rs, femu_cel_report_t *report) {
  uint32_t n = rs->fn_count;
  if (n == 0U) return FEMU_CEL_OK;
  uint32_t *first = (uint32_t *)calloc((size_t)n + 1U, sizeof(uint32_t));
  uint8_t *color = (uint8_t *)calloc(n, sizeof(uint8_t));
  uint32_t *memo = (uint32_t *)calloc(n, sizeof(uint32_t));
  uint8_t *roots = (uint8_t *)calloc(n, sizeof(uint8_t));
  /* During edge collection the first n bytes of the pending stack serve as the per-caller marks. */
  uint32_t *pending = (uint32_t *)calloc(n, sizeof(uint32_t));
  uint8_t *called = (uint8_t *)pending;
  if (first == NULL || color == NULL || memo == NULL || roots == NULL || pending == NULL) {
    free(first);
    free(color);
    free(memo);
    free(roots);
    free(pending);
    return FEMU_CEL_ERR_OOM;
  }
  cel_edge_sink_t root_sink = {.mark = roots};
  for (uint32_t s = 0U; s < rs->service_count; s++) {
    collect_condition_roots(rs, rs->services[s].blocks, rs->services[s].block_count, &root_sink);
  }

  /* Each function's callees, once each and ascending (the order the depth-first search and the report visit them). */
  bool arity_err = false;
  cel_edge_sink_t edges = {.mark = called, .listed = true};
  for (uint32_t i = 0U; i < n; i++) {
    uint32_t from = edges.count;
    for (uint32_t l = 0U; l < rs->fns[i].let_count; l++) {
      collect_fn_edges(rs, rs->fns[i].scope_id, rs->fns[i].let_asts[l], &edges, &arity_err);
    }
    collect_fn_edges(rs, rs->fns[i].scope_id, rs->fns[i].body_ast, &edges, &arity_err);
    if (edges.oom) break;
    if (edges.count - from > 1U) qsort(edges.list + from, edges.count - from, sizeof(uint32_t), cel_u32_cmp);
    for (uint32_t k = from; k < edges.count; k++) called[edges.list[k]] = 0U;
    first[i + 1U] = edges.count;
  }
  const uint32_t *targets = edges.list;

  static const femu_cel_err_t kGraphVerdict[3] = {FEMU_CEL_OK, FEMU_CEL_ERR_OOM, FEMU_CEL_ERR_FN_LIMIT};
  femu_cel_err_t verdict = kGraphVerdict[femu_cel_graph_verdict(edges.oom, arity_err)];
  uint32_t subject = n;
  if (verdict == FEMU_CEL_OK) {
    uint32_t top = 0U;
    for (uint32_t i = 0U; i < n; i++) {
      if (color[i] == 0U) dfs_call_graph(i, first, targets, color, memo, pending, &top, &subject);
      if (subject == 0U) break;
    }
    if (subject != n) verdict = FEMU_CEL_ERR_RECURSION;
  }
  /* The depth counts function-to-function calls, not frames, along the chains a condition
   * can start: 21 functions in a row make 20 calls and compile, one more does not
   * (`lint.rs:541`, `rules-programs.json` `recursion-depth-chain-21-calls`). */
  if (verdict == FEMU_CEL_OK) {
    uint32_t deepest = FEMU_CEL_MAX_CALL_DEPTH + 1U;
    for (uint32_t i = 0U; i < n; i++) {
      if (femu_cel_deeper_root(roots[i] != 0U, memo[i], deepest)) {
        deepest = memo[i];
        subject = i;
        verdict = FEMU_CEL_ERR_CALL_DEPTH;
      }
    }
  }

  if (report && (verdict == FEMU_CEL_ERR_RECURSION || verdict == FEMU_CEL_ERR_CALL_DEPTH)) {
    report->stage = "lint";
    report->offset = rs->fns[subject].declaration;
    if (verdict == FEMU_CEL_ERR_RECURSION) {
      report_text(report, "%.*s", femu_slice_from_cstr("Recursive call is not allowed."));
    } else {
      /* Follow the first deepest edge in declaration order through the caller of the forbidden call. */
      uint8_t stack[sizeof report->message];
      size_t used = 0;
      for (uint32_t step = 0; step <= FEMU_CEL_MAX_CALL_DEPTH; ++step) {
        femu_slice_t name = rs->fns[subject].name;
        if (!femu_cel_room(used, name.len, sizeof stack)) break;
        memcpy(stack + used, name.ptr, name.len);
        used += name.len;
        if (step == FEMU_CEL_MAX_CALL_DEPTH) {
          report_text(report, "Maximum allowed call depth of 20 is reached for [%.*s] call stack.",
                      femu_slice_from_bytes(stack, used));
          break;
        }
        if (!femu_cel_room(used, 2U, sizeof stack)) break;
        stack[used++] = '-';
        stack[used++] = '>';
        for (uint32_t k = first[subject]; k < first[subject + 1U]; ++k) {
          uint32_t next = targets[k];
          if (femu_cel_on_deepest(memo[next], memo[subject])) {
            subject = next;
            break;
          }
        }
      }
      if (!report->complete) {
        report_text(report, "%.*s", femu_slice_from_cstr("Maximum allowed call depth of 20 is reached."));
      }
    }
  }
  free(first);
  free(edges.list);
  free(pending);
  free(color);
  free(memo);
  free(roots);
  return verdict;
}

/* --- Bytecode Compiler --- */

static bool add_const(femu_cel_program_t *rs, cel_const_t c, uint32_t *out_idx) {
  if (rs->const_count >= rs->const_cap) {
    uint32_t ncap = femu_cel_doubled_cap(rs->const_cap, 64U);
    if (ncap == 0U) return false;
    cel_const_t *narr = (cel_const_t *)realloc(rs->consts, ncap * sizeof(cel_const_t));
    if (narr == NULL) return false;
    rs->consts = narr;
    rs->const_cap = ncap;
  }
  uint32_t idx = rs->const_count++;
  rs->consts[idx] = c;
  *out_idx = idx;
  return true;
}

static bool add_str_const(femu_cel_program_t *rs, femu_slice_t s, uint32_t *out_idx) {
  if (s.len == SIZE_MAX) return false;
  const cel_index_t *ix = &rs->str_index;
  uint64_t hash = str_key_hash((uint64_t)(uintptr_t)s.ptr, (uint64_t)s.len);
  int64_t found = const_with_str(rs->consts, rs->const_count, ix->slots, (size_t)ix->cap, ix->off, s, hash);
  if (found >= 0) {
    *out_idx = (uint32_t)found;
    return true;
  }
  cel_const_t c = {.u.ptr = s.ptr, .len = s.len};
  if (!add_const(rs, c, out_idx)) return false;
  cel_index_add(&rs->str_index, hash, *out_idx);
  return true;
}

static bool emit_bc(femu_cel_program_t *rs,
                    uint8_t op,
                    uint8_t subop,
                    uint16_t argc,
                    uint32_t a,
                    uint32_t b,
                    uint32_t *out_pc) {
  if (femu_cel_code_full(rs->code_count, rs->code_cap)) {
    uint32_t ncap = femu_cel_doubled_cap(rs->code_cap, 128U);
    if (ncap == 0U) return false;
    cel_bc_inst_t *narr = (cel_bc_inst_t *)realloc(rs->code, (size_t)ncap * sizeof(cel_bc_inst_t));
    if (narr == NULL) return false;
    rs->code = narr;
    rs->code_cap = ncap;
  }
  uint32_t pc = rs->code_count++;
  rs->code[pc].op = op;
  rs->code[pc].subop = subop;
  rs->code[pc].argc = argc;
  rs->code[pc].a = a;
  rs->code[pc].b = b;
  if (out_pc != NULL) *out_pc = pc;
  return true;
}

static femu_slice_t format_path_canonical(const femu_cel_val_t *pv, femu_arena_t *arena);
static bool compile_body(femu_cel_program_t *rs, uint32_t scope_id, const cel_ast_expr_t *e);

/* Preorder indices describe the tree even for branches that never run. All jumps to the end of an
 * expression land on its observation, including short-circuit and conditional jumps. */
static bool compile_expr_bc(femu_cel_program_t *rs, uint32_t scope_id, const cel_ast_expr_t *e) {
  if (rs->expression_count == rs->position_cap) {
    uint32_t cap = femu_cel_doubled_cap(rs->position_cap, 64U);
    if (cap == 0U) return false;
    femu_cel_position_t *positions = realloc(rs->positions, (size_t)cap * sizeof(*positions));
    if (!positions) return false;
    rs->positions = positions;
    rs->position_cap = cap;
  }
  if (e->kind == CEL_AST_IDENT && !rs->warned_database && !rs->local_database &&
      !rs->scopes[scope_id].captures_database && femu_slice_eq(e->u.str_v, femu_slice_from_cstr("database"))) {
    fprintf(stderr, "Rules warning at %u:%u: Invalid variable name: database.\n", e->line, e->col);
    rs->warned_database = true;
  }
  uint32_t id = rs->expression_count++;
  uint32_t entry = rs->code_count;
  if (!compile_body(rs, scope_id, e)) return false;
  /* A get has no regex operand. Use its spare slot for a source-only path label. */
  cel_bc_inst_t *last = &rs->code[rs->code_count - 1U];
  if (last->op == BC_CALL_METHOD && e->kind == CEL_AST_CALL && last->argc == 1U &&
      e->u.call_v.args[0]->kind == CEL_AST_PATH &&
      femu_slice_eq(e->u.call_v.callee->u.member_v.name, femu_slice_from_cstr("get"))) {
    const cel_ast_expr_t *path = e->u.call_v.args[0];
    size_t n = path->u.path_v.count;
    femu_slice_t *parts = femu_arena_alloc(&rs->arena, n * sizeof(*parts));
    if (!parts) return false;
    for (size_t i = 0; i < n; ++i) {
      const cel_path_seg_t *seg = &path->u.path_v.segs[i];
      parts[i] = seg->kind == CEL_PSEG_LITERAL ? seg->text : femu_slice_from_cstr("<dynamic>");
    }
    femu_cel_val_t display = {.kind = FEMU_CEL_VAL_PATH, .u.path_v = {.segs = parts, .count = n}};
    femu_slice_t label = format_path_canonical(&display, &rs->arena);
    if (!label.ptr || !add_str_const(rs, label, &last->b)) return false;
  }
  rs->code[entry].b = id;
  rs->positions[id] = (femu_cel_position_t){e->line, e->col, e->start, e->end, rs->expression_count};
  return emit_bc(rs, BC_OBSERVE, 0U, 0U, id, 0U, NULL);
}

static bool compile_body(femu_cel_program_t *rs, uint32_t scope_id, const cel_ast_expr_t *e) {
  if (!emit_bc(rs, BC_CHARGE, 0U, 0U, femu_cel_node_charge(e->parens), 0U, NULL)) return false;

  switch (e->kind) {
    case CEL_AST_NULL:
      return emit_bc(rs, BC_PUSH_NULL, 0U, 0U, 0U, 0U, NULL);
    case CEL_AST_BOOL:
      return emit_bc(rs, BC_PUSH_BOOL, e->u.bool_v ? 1U : 0U, 0U, 0U, 0U, NULL);
    case CEL_AST_INT: {
      cel_const_t c = {.u.i64 = e->u.int_v, .len = SIZE_MAX};
      uint32_t idx = 0U;
      return add_const(rs, c, &idx) && emit_bc(rs, BC_PUSH_INT, 0U, 0U, idx, 0U, NULL);
    }
    case CEL_AST_FLOAT: {
      cel_const_t c = {.u.f64 = e->u.float_v, .len = SIZE_MAX};
      uint32_t idx = 0U;
      return add_const(rs, c, &idx) && emit_bc(rs, BC_PUSH_FLOAT, 0U, 0U, idx, 0U, NULL);
    }
    case CEL_AST_STR: {
      uint32_t idx = 0U;
      return add_str_const(rs, e->u.str_v, &idx) &&
             emit_bc(rs, BC_PUSH_STR, 0U, 0U, idx, 0U, NULL);
    }
    case CEL_AST_IDENT: {
      uint32_t idx = 0U;
      return add_str_const(rs, e->u.str_v, &idx) &&
             emit_bc(rs, BC_LOAD_VAR, 0U, 0U, idx, 0U, NULL);
    }
    case CEL_AST_MEMBER: {
      uint32_t idx = 0U;
      return compile_expr_bc(rs, scope_id, e->u.member_v.obj) &&
             add_str_const(rs, e->u.member_v.name, &idx) &&
             emit_bc(rs, BC_MEMBER, 0U, 0U, idx, 0U, NULL);
    }
    case CEL_AST_INDEX:
      return compile_expr_bc(rs, scope_id, e->u.index_v.obj) &&
             compile_expr_bc(rs, scope_id, e->u.index_v.idx) &&
             emit_bc(rs, BC_INDEX, 0U, 0U, 0U, 0U, NULL);
    case CEL_AST_SLICE:
      return compile_expr_bc(rs, scope_id, e->u.slice_v.obj) &&
             compile_expr_bc(rs, scope_id, e->u.slice_v.lo) &&
             compile_expr_bc(rs, scope_id, e->u.slice_v.hi) &&
             emit_bc(rs, BC_SLICE, 0U, 0U, 0U, 0U, NULL);
    case CEL_AST_UNARY_NOT:
      return compile_expr_bc(rs, scope_id, e->u.unary_v) &&
             emit_bc(rs, BC_UNARY_NOT, 0U, 0U, 0U, 0U, NULL);
    case CEL_AST_UNARY_NEG:
      return compile_expr_bc(rs, scope_id, e->u.unary_v) &&
             emit_bc(rs, BC_UNARY_NEG, 0U, 0U, 0U, 0U, NULL);
    case CEL_AST_IS:
      return compile_expr_bc(rs, scope_id, e->u.is_v.expr) &&
             emit_bc(rs, BC_IS_TYPE, (uint8_t)e->u.is_v.is_type, 0U, 0U, 0U, NULL);
    case CEL_AST_BINOP: {
      cel_binop_t op = e->u.bin_v.op;
      if (op == CEL_BOP_OR) {
        if (!compile_expr_bc(rs, scope_id, e->u.bin_v.lhs)) return false;
        uint32_t step_pc = 0U;
        if (!emit_bc(rs, BC_OR_STEP, 0U, 0U, 0U, 0U, &step_pc)) return false;
        if (!compile_expr_bc(rs, scope_id, e->u.bin_v.rhs)) return false;
        if (!emit_bc(rs, BC_OR_JOIN, 0U, 0U, 0U, 0U, NULL)) return false;
        rs->code[step_pc].a = rs->code_count;
        return true;
      }
      if (op == CEL_BOP_AND) {
        if (!compile_expr_bc(rs, scope_id, e->u.bin_v.lhs)) return false;
        uint32_t step_pc = 0U;
        if (!emit_bc(rs, BC_AND_STEP, 0U, 0U, 0U, 0U, &step_pc)) return false;
        if (!compile_expr_bc(rs, scope_id, e->u.bin_v.rhs)) return false;
        if (!emit_bc(rs, BC_AND_JOIN, 0U, 0U, 0U, 0U, NULL)) return false;
        rs->code[step_pc].a = rs->code_count;
        return true;
      }
      /* eval.rs binary evaluates the left operand with '?'. Only && and || can absorb an error. */
      if (!compile_expr_bc(rs, scope_id, e->u.bin_v.lhs)) return false;
      uint32_t left_result = rs->code_count - 1U;
      if (!compile_expr_bc(rs, scope_id, e->u.bin_v.rhs) ||
          !emit_bc(rs, BC_BINOP, (uint8_t)op, 0U, 0U, 0U, NULL)) return false;
      rs->code[left_result].b = rs->code_count;
      return true;
    }
    case CEL_AST_TERNARY: {
      if (!compile_expr_bc(rs, scope_id, e->u.tern_v.cond)) return false;
      uint32_t c_pc = 0U;
      if (!emit_bc(rs, BC_TERNARY_COND, 0U, 0U, 0U, 0U, &c_pc)) return false;
      if (!compile_expr_bc(rs, scope_id, e->u.tern_v.then_e)) return false;
      uint32_t j_pc = 0U;
      if (!emit_bc(rs, BC_JUMP, 0U, 0U, 0U, 0U, &j_pc)) return false;
      uint32_t else_pc = rs->code_count;
      if (!compile_expr_bc(rs, scope_id, e->u.tern_v.else_e)) return false;
      uint32_t end_pc = rs->code_count;
      rs->code[c_pc].a = else_pc;
      rs->code[c_pc].b = end_pc;
      rs->code[j_pc].a = end_pc;
      return true;
    }
    case CEL_AST_LIST: {
      for (uint32_t i = 0U; i < e->u.list_v.count; i++) {
        if (!compile_expr_bc(rs, scope_id, e->u.list_v.items[i])) return false;
      }
      return emit_bc(rs, BC_MAKE_LIST, 0U, (uint16_t)e->u.list_v.count, 0U, 0U, NULL);
    }
    case CEL_AST_MAP: {
      for (uint32_t i = 0U; i < e->u.map_v.count; i++) {
        uint32_t kidx = 0U;
        if (!add_str_const(rs, e->u.map_v.entries[i].key, &kidx)) return false;
        if (!emit_bc(rs, BC_PUSH_STR, 0U, 0U, kidx, 0U, NULL)) return false;
        if (!compile_expr_bc(rs, scope_id, e->u.map_v.entries[i].val)) return false;
      }
      return emit_bc(rs, BC_MAKE_MAP, 0U, (uint16_t)e->u.map_v.count, 0U, 0U, NULL);
    }
    case CEL_AST_PATH: {
      for (uint32_t i = 0U; i < e->u.path_v.count; i++) {
        const cel_path_seg_t *sg = &e->u.path_v.segs[i];
        if (sg->kind == CEL_PSEG_BINDING) {
          if (!compile_expr_bc(rs, scope_id, sg->bind_expr)) return false;
        } else {
          uint32_t sidx = 0U;
          if (!add_str_const(rs, sg->text, &sidx)) return false;
          if (!emit_bc(rs, BC_PUSH_STR, 0U, 0U, sidx, 0U, NULL)) return false;
        }
      }
      return emit_bc(rs, BC_MAKE_PATH, 0U, (uint16_t)e->u.path_v.count, 0U, 0U, NULL);
    }
    case CEL_AST_CALL: {
      const cel_ast_expr_t *cal = e->u.call_v.callee;
      /* Note: `eval.rs:5030` does not charge `callee` when `Ident` or `Member` (except parens) */
      if (cal->parens > 0U) {
        if (!emit_bc(rs, BC_CHARGE, 0U, 0U, cal->parens, 0U, NULL)) return false;
      }
      uint32_t form = femu_cel_call_form(cal->kind == CEL_AST_IDENT, cal->kind == CEL_AST_MEMBER, cal->parens);
      if (form == 0U) {
        for (uint32_t i = 0U; i < e->u.call_v.argc; i++) {
          if (!compile_expr_bc(rs, scope_id, e->u.call_v.args[i])) return false;
        }
        int32_t fn_id = resolve_fn_in_scope(rs, scope_id, cal->u.str_v);
        if (femu_cel_resolved(fn_id)) {
          return emit_bc(rs, BC_CALL_USER, 0U, (uint16_t)e->u.call_v.argc, (uint32_t)fn_id, 0U, NULL);
        }
        uint32_t nidx = 0U;
        return add_str_const(rs, cal->u.str_v, &nidx) &&
               emit_bc(rs, BC_CALL_GLOBAL, 0U, (uint16_t)e->u.call_v.argc, nidx, 0U, NULL);
      }
      if (form == 1U) {
        if (!compile_expr_bc(rs, scope_id, cal->u.member_v.obj)) return false;
        for (uint32_t i = 0U; i < e->u.call_v.argc; i++) {
          if (!compile_expr_bc(rs, scope_id, e->u.call_v.args[i])) return false;
        }
        uint32_t midx = 0U;
        uint32_t rslot = femu_cel_regex_operand(e->u.call_v.regex_slot);
        return add_str_const(rs, cal->u.member_v.name, &midx) &&
               emit_bc(rs, BC_CALL_METHOD, 0U, (uint16_t)e->u.call_v.argc, midx, rslot, NULL);
      }
      rs->compile_err = FEMU_CEL_ERR_SYNTAX;
      return false;
    }
  }
  rs->compile_err = FEMU_CEL_ERR_SYNTAX;
  return false;
}

static bool compile_match_blocks_bc(femu_cel_program_t *rs, cel_match_block_t *blocks, uint32_t count) {
  for (uint32_t i = 0U; i < count; i++) {
    cel_match_block_t *mb = &blocks[i];
    for (uint32_t a = 0U; a < mb->allow_count; a++) {
      if (femu_cel_allow_needs_code(mb->allows[a].unconditional)) {
        mb->allows[a].cond_pc = rs->code_count;
        if (!compile_expr_bc(rs, mb->scope_id, mb->allows[a].cond_ast)) return false;
        if (!emit_bc(rs, BC_RET, 0U, 0U, 0U, 0U, NULL)) return false;
      }
    }
    if (!compile_match_blocks_bc(rs, mb->children, mb->child_count)) return false;
  }
  return true;
}

femu_cel_err_t femu_cel_compile(femu_slice_t source,
                                femu_cel_ruleset_t **out_rules,
                                uint32_t *out_err_line,
                                uint32_t *out_err_col) {
  return femu_cel_compile_lone(source, false, out_rules, out_err_line, out_err_col);
}

femu_cel_err_t femu_cel_compile_lone(femu_slice_t source,
                                     bool lone_surrogates_production,
                                     femu_cel_ruleset_t **out_rules,
                                     uint32_t *out_err_line,
                                     uint32_t *out_err_col) {
  return femu_cel_compile_lone_with_diagnostic(source, lone_surrogates_production, out_rules, out_err_line,
                                               out_err_col, NULL);
}

static void cel_program_release(femu_cel_program_t *rs) {
  if (!femu_ref_release(&rs->refs)) return;
  for (uint32_t i = 0U; i < rs->regex_count; i++) {
    femu_re2_destroy(&rs->regexes[i]);
  }
  free(rs->regexes);
  free(rs->consts);
  free(rs->positions);
  free(rs->code);
  free(rs->fns);
  free(rs->scopes);
  cel_index_free(&rs->fn_index);
  cel_index_free(&rs->str_index);
  femu_arena_destroy(&rs->arena);
  free(rs);
}

/* The two local records share one allocation with their owner. Counts stay lazy:
 * cloning never allocates or walks an array proportional to the program size. */
typedef struct {
  femu_cel_ruleset_t rules;
  femu_cel_coverage_t local[2];
} cel_ruleset_storage_t;

static femu_cel_ruleset_t *cel_ruleset_new(femu_cel_program_t *program) {
  cel_ruleset_storage_t *storage = calloc(1U, sizeof(*storage));
  if (!storage) return NULL;
  storage->rules.program = program;
  storage->rules.rules_version = program->rules_version;
  for (unsigned i = 0; i < 2; i++) {
    storage->rules.coverage[i] = &storage->local[i];
    storage->local[i].positions = program->positions;
    storage->local[i].size = program->expression_count;
  }
  if (program->has_storage) storage->local[FEMU_CEL_SERVICE_STORAGE].storage_source = program->source;
  return &storage->rules;
}

bool femu_cel_program_matches(const femu_cel_ruleset_t *rules, femu_slice_t source, bool strict) {
  const femu_cel_program_t *program = rules ? rules->program : NULL;
  return femu_cel_program_can_share(program != NULL, program && program->lone_surrogates_production == strict,
                                    program && source.ptr && femu_slice_eq(program->source, source));
}

femu_cel_ruleset_t *femu_cel_ruleset_clone_shared(const femu_cel_ruleset_t *parent) {
  if (!parent || !parent->program) return NULL;
  femu_cel_ruleset_t *copy = cel_ruleset_new(parent->program);
  if (copy) femu_ref_retain(&parent->program->refs);
  return copy;
}

static femu_cel_err_t compile_source(femu_slice_t source, bool lone_surrogates_production,
                                     femu_cel_ruleset_t **out_rules, uint32_t *out_err_line,
                                     uint32_t *out_err_col, femu_cel_diagnostic_t *out_diagnostic,
                                     femu_cel_report_t *report) {
  if (out_err_line != NULL) *out_err_line = 1U;
  if (out_err_col != NULL) *out_err_col = 1U;
  if (out_diagnostic != NULL) *out_diagnostic = FEMU_CEL_DIAGNOSTIC_NONE;
  if (out_rules == NULL) return FEMU_CEL_ERR_SYNTAX;
  *out_rules = NULL;
  if (source.len > 0U && source.ptr == NULL) return FEMU_CEL_ERR_SYNTAX;

  if (!femu_cel_rules_limits_valid((uint64_t)source.len, 0U, 0U, 0U, 0U, 0U, 0U, 0U)) {
    return FEMU_CEL_ERR_SOURCE_TOO_LARGE;
  }
  if (source.len > 0U && !femu_utf8_validate(source.ptr, source.len)) {
    return FEMU_CEL_ERR_INVALID_UTF8;
  }
  /* Reject control characters other than `\t`, `\n`, `\r` (`parse.rs:5`) */
  size_t invalid = source.len == 0U ? 0U : femu_cel_control_at(source.ptr, source.len);
  if (invalid != source.len) {
    if (report) {
      report->offset = invalid;
      report_text(report, "%.*s", femu_slice_from_cstr("control character in source"));
    }
    if (out_err_line != NULL && out_err_col != NULL) {
      compute_line_col(source.ptr, source.len, invalid, out_err_line, out_err_col);
    }
    return FEMU_CEL_ERR_SYNTAX;
  }

  femu_cel_program_t *rs = calloc(1U, sizeof(*rs));
  if (rs == NULL) return FEMU_CEL_ERR_OOM;
  femu_ref_init(&rs->refs, 1U);
  if (!femu_arena_init(&rs->arena, 8192U)) {
    cel_program_release(rs);
    return FEMU_CEL_ERR_OOM;
  }
  if (source.len != 0U) {
    rs->source = arena_dup_slice(&rs->arena, source.ptr, source.len);
    if (!rs->source.ptr) {
      cel_program_release(rs);
      return FEMU_CEL_ERR_OOM;
    }
  }
  rs->rules_version = 1U;
  rs->lone_surrogates_production = lone_surrogates_production;

  uint32_t top_scope = alloc_scope(rs, UINT32_MAX, 0U);
  if (top_scope == UINT32_MAX) {
    cel_program_release(rs);
    return FEMU_CEL_ERR_OOM;
  }

  cel_parser_t p;
  memset(&p, 0, sizeof(p));
  p.report = report;
  p.src = rs->source.ptr;
  p.len = source.len;
  p.rs = rs;

  /* Optional `rules_version = '1' | '2';` */
  size_t sv0 = p.pos;
  cel_tok_t t0;
  if (!next_token(&p, &t0)) goto fail;
  if (tok_is_ident(t0.kind, t0.text.ptr, t0.text.len, CEL_LITERAL_BYTES("rules_version"))) {
    if (!expect_punct(&p, '=')) goto fail;
    cel_tok_t vt;
    if (!next_token(&p, &vt) || vt.kind != TOK_STR) {
      p_fail(&p.err, &p.err_offset, FEMU_CEL_ERR_SYNTAX, p.pos);
      goto fail;
    }
    if (femu_slice_eq(vt.text, femu_slice_from_cstr("1"))) {
      rs->rules_version = 1U;
    } else if (femu_slice_eq(vt.text, femu_slice_from_cstr("2"))) {
      rs->rules_version = 2U;
    } else {
      if (report) {
        report->stage = "static";
        report_text(report, "unsupported rules_version `%.*s`", vt.text);
      }
      p_fail(&p.err, &p.err_offset, FEMU_CEL_ERR_UNSUPPORTED_VERSION, sv0);
      goto fail;
    }
    size_t sv_semi = p.pos;
    cel_tok_t semi;
    if (!next_token(&p, &semi)) goto fail;
    if (!tok_is_punct(semi.kind, semi.text.ptr, semi.text.len, ';')) p.pos = sv_semi;
  } else {
    p.pos = sv0;
  }

  cel_service_compiled_t tmp_services[8];
  uint32_t scnt = 0U;

  for (;;) {
    cel_tok_t kw;
    size_t kw_at = p.pos;
    if (!next_token(&p, &kw)) goto fail;
    if (kw.kind == TOK_EOF) break;

    if (tok_is_ident(kw.kind, kw.text.ptr, kw.text.len, CEL_LITERAL_BYTES("function"))) {
      if (!parse_function_decl(&p, top_scope)) goto fail;
      continue;
    }
    if (!tok_is_ident(kw.kind, kw.text.ptr, kw.text.len, CEL_LITERAL_BYTES("service"))) {
      if (report) {
        report_text(report, "%.*s", femu_slice_from_cstr("expected `service`"));
        kw_at = kw.start_pos;
      }
      p_fail(&p.err, &p.err_offset, FEMU_CEL_ERR_SYNTAX, kw_at);
      goto fail;
    }
    if (scnt >= 8U) {
      p_fail(&p.err, &p.err_offset, FEMU_CEL_ERR_SYNTAX, kw_at);
      goto fail;
    }

    cel_tok_t s1;
    if (!next_token(&p, &s1) || s1.kind != TOK_IDENT) {
      p_fail(&p.err, &p.err_offset, FEMU_CEL_ERR_SYNTAX, p.pos);
      goto fail;
    }
    if (!expect_punct(&p, '.')) goto fail;
    cel_tok_t s2;
    if (!next_token(&p, &s2) || s2.kind != TOK_IDENT) {
      p_fail(&p.err, &p.err_offset, FEMU_CEL_ERR_SYNTAX, p.pos);
      goto fail;
    }

    femu_cel_service_t skind = FEMU_CEL_SERVICE_FIRESTORE;
    if (femu_slice_eq(s1.text, femu_slice_from_cstr("cloud")) &&
        femu_slice_eq(s2.text, femu_slice_from_cstr("firestore"))) {
      skind = FEMU_CEL_SERVICE_FIRESTORE;
    } else if (femu_slice_eq(s1.text, femu_slice_from_cstr("firebase")) &&
               femu_slice_eq(s2.text, femu_slice_from_cstr("storage"))) {
      skind = FEMU_CEL_SERVICE_STORAGE;
    } else {
      p_fail(&p.err, &p.err_offset, FEMU_CEL_ERR_SYNTAX, kw_at);
      goto fail;
    }

    uint32_t svc_scope = alloc_scope(rs, top_scope, 0U);
    if (svc_scope == UINT32_MAX) {
      p_fail(&p.err, &p.err_offset, FEMU_CEL_ERR_OOM, kw_at);
      goto fail;
    }

    if (!expect_punct(&p, '{')) goto fail;

    cel_match_block_t *svc_blocks = NULL;
    uint32_t bcnt = 0U, bcap = 0U;
    for (;;) {
      size_t it_at = p.pos;
      cel_tok_t bt;
      if (!next_token(&p, &bt)) goto fail;
      if (tok_is_punct(bt.kind, bt.text.ptr, bt.text.len, '}')) break;
      if (tok_is_ident(bt.kind, bt.text.ptr, bt.text.len, CEL_LITERAL_BYTES("function"))) {
        if (!parse_function_decl(&p, svc_scope)) goto fail;
      } else if (tok_is_ident(bt.kind, bt.text.ptr, bt.text.len, CEL_LITERAL_BYTES("match"))) {
        if (!grow_stmt_list(&rs->arena, (void **)&svc_blocks, &bcap, bcnt, sizeof(*svc_blocks))) {
          p_fail(&p.err, &p.err_offset, FEMU_CEL_ERR_OOM, it_at);
          goto fail;
        }
        if (!parse_match_block(&p, svc_scope, 0U, 0U, 0U, &svc_blocks[bcnt])) goto fail;
        bcnt++;
      } else {
        /* Note: `allow` directly inside `service` outside `match` is invalid (`parse.rs:844`) */
        if (report && tok_is_ident(bt.kind, bt.text.ptr, bt.text.len, CEL_LITERAL_BYTES("allow"))) {
          report_text(report, "%.*s", femu_slice_from_cstr("`allow` is only valid inside a `match` block"));
          it_at = bt.start_pos;
        } else if (report && bt.kind == TOK_EOF) {
          report_text(report, "%.*s", femu_slice_from_cstr("expected `}` before end of input"));
          it_at = p.pos;
        }
        p_fail(&p.err, &p.err_offset, FEMU_CEL_ERR_SYNTAX, it_at);
        goto fail;
      }
    }

    if (skind == FEMU_CEL_SERVICE_STORAGE) rs->has_storage = true;
    tmp_services[scnt].kind = skind;
    tmp_services[scnt].root_scope_id = svc_scope;
    tmp_services[scnt].block_count = bcnt;
    tmp_services[scnt].blocks = svc_blocks;
    scnt++;
  }

  if (scnt == 0U) {
    if (report) report_text(report, "%.*s", femu_slice_from_cstr("expected at least one `service` block"));
    p_fail(&p.err, &p.err_offset, FEMU_CEL_ERR_SYNTAX, p.pos);
    goto fail;
  }

  rs->service_count = scnt;
  rs->services = (cel_service_compiled_t *)femu_arena_alloc(&rs->arena, scnt * sizeof(cel_service_compiled_t));
  if (rs->services == NULL) {
    p_fail(&p.err, &p.err_offset, FEMU_CEL_ERR_OOM, p.pos);
    goto fail;
  }
  memcpy(rs->services, tmp_services, scnt * sizeof(cel_service_compiled_t));

  /* Verify non-recursive call graph & call depth <= 20 */
  femu_cel_err_t cg_err = verify_call_graph(rs, report);
  if (cg_err != FEMU_CEL_OK) {
    cel_program_release(rs);
    return cg_err;
  }

  /* Compile all functions & `allow` conditions into flat bytecode */
  for (uint32_t i = 0U; i < rs->fn_count; i++) {
    cel_fn_compiled_t *fn = &rs->fns[i];
    rs->local_database = fn->database_param;
    for (uint32_t l = 0U; l < fn->let_count; l++) {
      fn->lets[l].entry_pc = rs->code_count;
      if (!compile_expr_bc(rs, fn->scope_id, fn->let_asts[l]) ||
          !emit_bc(rs, BC_RET, 1U, 0U, 0U, 0U, NULL)) {
        femu_cel_err_t cerr = rs->compile_err != FEMU_CEL_OK ? rs->compile_err : FEMU_CEL_ERR_OOM;
        cel_program_release(rs);
        return cerr;
      }
      rs->local_database |= femu_slice_eq(fn->lets[l].name, femu_slice_from_cstr("database"));
    }
    fn->body_pc = rs->code_count;
    if (!compile_expr_bc(rs, fn->scope_id, fn->body_ast) ||
        !emit_bc(rs, BC_RET, 0U, 0U, 0U, 0U, NULL)) {
      femu_cel_err_t cerr = rs->compile_err != FEMU_CEL_OK ? rs->compile_err : FEMU_CEL_ERR_OOM;
      cel_program_release(rs);
      return cerr;
    }
  }
  rs->local_database = false;
  for (uint32_t s = 0U; s < rs->service_count; s++) {
    if (!compile_match_blocks_bc(rs, rs->services[s].blocks, rs->services[s].block_count)) {
      femu_cel_err_t cerr = rs->compile_err != FEMU_CEL_OK ? rs->compile_err : FEMU_CEL_ERR_OOM;
      cel_program_release(rs);
      return cerr;
    }
  }

  *out_rules = cel_ruleset_new(rs);
  if (!*out_rules) {
    cel_program_release(rs);
    return FEMU_CEL_ERR_OOM;
  }
  return FEMU_CEL_OK;

fail:
  if (out_err_line != NULL && out_err_col != NULL) {
    compute_line_col(source.ptr, source.len, p.err_offset, out_err_line, out_err_col);
  }
  if (report) report->offset = p.err_offset;
  if (out_diagnostic != NULL) *out_diagnostic = p.diagnostic;
  femu_cel_err_t ret = p.err != FEMU_CEL_OK ? p.err : FEMU_CEL_ERR_SYNTAX;
  cel_program_release(rs);
  return ret;
}

femu_cel_err_t femu_cel_compile_lone_with_diagnostic(femu_slice_t source,
                                                     bool lone_surrogates_production,
                                                     femu_cel_ruleset_t **out_rules,
                                                     uint32_t *out_err_line,
                                                     uint32_t *out_err_col,
                                                     femu_cel_diagnostic_t *out_diagnostic) {
  return compile_source(source, lone_surrogates_production, out_rules, out_err_line, out_err_col, out_diagnostic, NULL);
}

femu_cel_err_t femu_cel_compile_report(femu_slice_t source, bool strict, femu_cel_ruleset_t **rules,
                                       femu_cel_report_t *report) {
  if (!report) return FEMU_CEL_ERR_SYNTAX;
  *report = (femu_cel_report_t){.stage = "syntax"};
  femu_cel_err_t err = compile_source(source, strict, rules, NULL, NULL, NULL, report);
  if (err == FEMU_CEL_OK) report->stage = "evaluation";
  if (err == FEMU_CEL_ERR_OOM) report->stage = "resource";
  compute_line_col(source.ptr, source.len, report->offset, &report->line, &report->column);
  return err;
}

void femu_cel_destroy(femu_cel_ruleset_t *rs) {
  if (rs == NULL) return;
  femu_cel_coverage_destroy(rs->coverage[0]);
  femu_cel_coverage_destroy(rs->coverage[1]);
  cel_program_release(rs->program);
  free(rs);
}

/* --- Runtime Value Helpers & Exact Numeric / Collection Operations --- */

static femu_cel_val_t make_soft_err(void)
  _ensures(return.kind == 17)
{
  femu_cel_val_t v;
  memset(&v, 0, sizeof(v));
  v.kind = FEMU_CEL_VAL_SOFT_ERR;
  return v;
}

static femu_cel_val_t make_hard_err(void)
  _ensures(return.kind == 18)
{
  femu_cel_val_t v;
  memset(&v, 0, sizeof(v));
  v.kind = FEMU_CEL_VAL_HARD_ERR;
  return v;
}

static femu_cel_val_t make_bool_val(bool b)
  _ensures(return.kind == 1)
  _ensures(return.u.bool_v._active && return.u.bool_v == b)
{
  femu_cel_val_t v;
  memset(&v, 0, sizeof(v));
  v.kind = FEMU_CEL_VAL_BOOL;
  v.u.bool_v = b;
  return v;
}

static femu_cel_val_t make_int_val(int64_t i)
  _ensures(return.kind == 2)
  _ensures(return.u.int_v._active && return.u.int_v == i)
{
  femu_cel_val_t v;
  memset(&v, 0, sizeof(v));
  v.kind = FEMU_CEL_VAL_INT;
  v.u.int_v = i;
  return v;
}

static femu_cel_val_t make_float_val(double d)
  _ensures(return.kind == 3)
  _ensures((_Bool)_inline_pulse(($(return)).fld_u == Union_femu_cel_val_anon_1_float_v $(d)))
{
  femu_cel_val_t v;
  memset(&v, 0, sizeof(v));
  v.kind = FEMU_CEL_VAL_FLOAT;
  v.u.float_v = d;
  return v;
}

static femu_cel_val_t make_str_val(femu_slice_t s)
  _ensures(return.kind == 4)
  _ensures((_Bool)_inline_pulse(($(return)).fld_u == Union_femu_cel_val_anon_1_slice_v $(s)))
{
  femu_cel_val_t v;
  memset(&v, 0, sizeof(v));
  v.kind = FEMU_CEL_VAL_STRING;
  v.u.slice_v = s;
  return v;
}

static femu_cel_val_t make_fragment_val(uint16_t unit)
  _ensures(return.kind == 5)
  _ensures(return.u.fragment_u16._active && return.u.fragment_u16 == unit)
{
  femu_cel_val_t v;
  memset(&v, 0, sizeof(v));
  v.kind = FEMU_CEL_VAL_FRAGMENT;
  v.u.fragment_u16 = unit;
  return v;
}

static uint8_t val_to_kleene4(const femu_cel_val_t *v)
  _requires(v->kind == 1 ==> v->u.bool_v._active)
  _ensures(return == (v->kind == 18 ? 3 : (v->kind == 1 ? (v->u.bool_v ? 1 : 0) : 2)))
{
  /* `SOFT_ERR` or a non-boolean type error is 2. */
  bool boolean = v->kind == FEMU_CEL_VAL_BOOL;
  return femu_cel_kleene4_of(v->kind == FEMU_CEL_VAL_HARD_ERR, boolean, boolean && v->u.bool_v);
}

static femu_cel_val_t kleene4_to_val(uint8_t k4)
  _ensures(return.kind == (k4 <= 1 ? 1 : (k4 == 3 ? 18 : 17)))
  _ensures(k4 <= 1 ==> (return.u.bool_v._active && return.u.bool_v == (k4 == 1)))
{
  if (k4 == 0U) return make_bool_val(false);
  if (k4 == 1U) return make_bool_val(true);
  if (k4 == 3U) return make_hard_err();
  return make_soft_err();
}

_Static_assert(FEMU_CEL_VAL_PARTIAL_MAP == 14 && FEMU_CEL_VAL_SOFT_ERR == 17 && FEMU_CEL_VAL_PARTIAL_LIST == 19 &&
               FEMU_CEL_VAL_QUERY_DATA == 22, "femu_cel_abstract_kind uses the value kind IDs");
_Static_assert(CEL_BOP_EQ == 2 && CEL_BOP_NE == 3 && CEL_BOP_LT == 4 && CEL_BOP_LE == 5 && CEL_BOP_GT == 6 &&
               CEL_BOP_GE == 7, "femu_cel_bound_answer uses the bytecode operator IDs");
_Static_assert(CEL_IS_BYTES == 1 && CEL_IS_FLOAT == 3 && CEL_IS_INT == 4 && CEL_IS_NUMBER == 8 && CEL_IS_STRING == 11 &&
               CEL_IS_TIMESTAMP == 12, "femu_cel_bound_type uses the type test IDs");

/* The entry of a map, or of the known part of a partial one. */
static const femu_cel_val_t *cel_map_lookup(const femu_cel_val_t *m, femu_slice_t key) {
  if (m != NULL && m->kind == FEMU_CEL_VAL_PARTIAL_MAP_EXCLUDING) m = m->u.diff_v.lhs_map;
  if (m == NULL || (m->kind != FEMU_CEL_VAL_MAP && m->kind != FEMU_CEL_VAL_PARTIAL_MAP && m->kind != FEMU_CEL_VAL_QUERY_DATA)) {
    return NULL;
  }
  if (m->u.map_v.count == 0U) return NULL;
  const femu_cel_kv_t *entries = m->u.map_v.entries;
  for (size_t i = 0U; i < m->u.map_v.count; i++) {
    if (femu_slice_eq(entries[i].key, key)) {
      return entries[i].val;
    }
  }
  return NULL;
}

#define CEL_EQ_MAX_STEPS 100000U
enum { CEL_EQ_FALSE = 0, CEL_EQ_TRUE = 1, CEL_EQ_SOFT_ERR = 2, CEL_EQ_HARD_ERR = 3 };

static int cel_strict_equal(const femu_cel_val_t *a, const femu_cel_val_t *b, uint32_t *steps);
static int cel_values_equal(const femu_cel_val_t *a, const femu_cel_val_t *b, uint32_t *steps);

/* What cel_compare_ord gives for a number and NaN, which no order relation holds between. */
#define CEL_UNORDERED 2
static bool cel_compare_ord(const femu_cel_val_t *a, const femu_cel_val_t *b, int *out_cmp);

/* Exact `int64` vs `double` comparison via Z3-proved 80-bit `femu_encode_*_number_key` */
static bool cel_cmp_numbers(const femu_cel_val_t *a, const femu_cel_val_t *b, int *out_cmp) {
  if (a->kind == FEMU_CEL_VAL_FLOAT && isnan(a->u.float_v)) return false;
  if (b->kind == FEMU_CEL_VAL_FLOAT && isnan(b->u.float_v)) return false;
  if (a->kind == FEMU_CEL_VAL_INT && b->kind == FEMU_CEL_VAL_INT) {
    *out_cmp = femu_cel_i64_order(a->u.int_v, b->u.int_v);
    return true;
  }
  uint8_t ka[10];
  uint8_t kb[10];
  if (a->kind == FEMU_CEL_VAL_INT) femu_encode_i64_number_key(a->u.int_v, ka);
  else femu_encode_f64_number_key(a->u.float_v, ka);
  if (b->kind == FEMU_CEL_VAL_INT) femu_encode_i64_number_key(b->u.int_v, kb);
  else femu_encode_f64_number_key(b->u.float_v, kb);
  *out_cmp = femu_cel_sign(memcmp(ka, kb, 10U));
  return true;
}

static int cel_map_diff_key_class(const femu_cel_val_t *lm,
                                  const femu_cel_val_t *rm,
                                  femu_slice_t key,
                                  uint32_t *steps) {
  const femu_cel_val_t *lv = cel_map_lookup(lm, key);
  const femu_cel_val_t *rv = cel_map_lookup(rm, key);
  if (lv == NULL || rv == NULL) {
    return femu_cel_key_class(lv != NULL, rv != NULL, false);
  }
  int eq = cel_values_equal(lv, rv, steps);
  if (eq == CEL_EQ_HARD_ERR) return -2;
  if (eq == CEL_EQ_SOFT_ERR) return -1;
  return femu_cel_key_class(true, true, eq == CEL_EQ_TRUE);
}

static int cel_map_diff_equal(const femu_cel_val_t *a, const femu_cel_val_t *b, uint32_t *steps) {
  const femu_cel_val_t *maps[4] = {
      a->u.diff_v.lhs_map,
      a->u.diff_v.rhs_map,
      b->u.diff_v.lhs_map,
      b->u.diff_v.rhs_map,
  };
  /* Index = class + 2: 0=HARD_ERR(-2), 1=SOFT_ERR(-1), 2=absent(0), 3=removed(1), 4=added(2), 5=changed(3), 6=unchanged(4). */
  static const int8_t k_res[7][7] = {
      {CEL_EQ_HARD_ERR, CEL_EQ_HARD_ERR, CEL_EQ_HARD_ERR, CEL_EQ_HARD_ERR, CEL_EQ_HARD_ERR, CEL_EQ_HARD_ERR, CEL_EQ_HARD_ERR},
      {CEL_EQ_HARD_ERR, CEL_EQ_SOFT_ERR, CEL_EQ_SOFT_ERR, CEL_EQ_SOFT_ERR, CEL_EQ_SOFT_ERR, CEL_EQ_SOFT_ERR, CEL_EQ_SOFT_ERR},
      {CEL_EQ_HARD_ERR, CEL_EQ_SOFT_ERR, CEL_EQ_TRUE,     CEL_EQ_FALSE,    CEL_EQ_FALSE,    CEL_EQ_FALSE,    CEL_EQ_FALSE},
      {CEL_EQ_HARD_ERR, CEL_EQ_SOFT_ERR, CEL_EQ_FALSE,    CEL_EQ_TRUE,     CEL_EQ_FALSE,    CEL_EQ_FALSE,    CEL_EQ_FALSE},
      {CEL_EQ_HARD_ERR, CEL_EQ_SOFT_ERR, CEL_EQ_FALSE,    CEL_EQ_FALSE,    CEL_EQ_TRUE,     CEL_EQ_FALSE,    CEL_EQ_FALSE},
      {CEL_EQ_HARD_ERR, CEL_EQ_SOFT_ERR, CEL_EQ_FALSE,    CEL_EQ_FALSE,    CEL_EQ_FALSE,    CEL_EQ_TRUE,     CEL_EQ_FALSE},
      {CEL_EQ_HARD_ERR, CEL_EQ_SOFT_ERR, CEL_EQ_FALSE,    CEL_EQ_FALSE,    CEL_EQ_FALSE,    CEL_EQ_FALSE,    CEL_EQ_TRUE},
  };
  for (size_t m = 0U; m < 4U; m++) {
    for (size_t i = 0U; i < maps[m]->u.map_v.count; i++) {
      femu_slice_t key = maps[m]->u.map_v.entries[i].key;
      int lc = cel_map_diff_key_class(maps[0], maps[1], key, steps);
      int rc = cel_map_diff_key_class(maps[2], maps[3], key, steps);
      int res = k_res[lc + 2][rc + 2];
      if (res != CEL_EQ_TRUE) return res;
    }
  }
  return CEL_EQ_TRUE;
}

/* `member op c` for every member of the BOUNDED value `v` at once (reference `eval.rs` `range_relation` and the
 * `NotOneOf` arms): true or false when they all agree, a soft error otherwise. `op` is `==` or an order, and `c` a
 * concrete value. */
static int cel_bounded_relation(const femu_cel_val_t *v, cel_binop_t op, const femu_cel_val_t *c, uint32_t *steps) {
  bool equality = op == CEL_BOP_EQ;
  bool ranged = false, below = false, above = false, at_lower = false, at_upper = false;
  for (size_t i = 0U; i < v->u.map_v.count; i++) {
    const femu_cel_kv_t *bound = &v->u.map_v.entries[i];
    uint32_t form = femu_cel_bound_form(bound->key.ptr[0], bound->key.len);
    if (form == 0U) {
      if (!equality) continue;
      int eq = cel_values_equal(bound->val, c, steps);
      if (eq == CEL_EQ_HARD_ERR) return CEL_EQ_HARD_ERR;
      if (eq == CEL_EQ_TRUE) return CEL_EQ_FALSE;
      continue;
    }
    ranged = true;
    if (femu_cel_order_class((uint32_t)bound->val->kind, (uint32_t)c->kind) == 0U) {
      /* No member is of the constant's class: none equals it, and none can be ordered against it. */
      return equality ? CEL_EQ_FALSE : CEL_EQ_SOFT_ERR;
    }
    int cmp = 0;
    if (!cel_compare_ord(c, bound->val, &cmp) || cmp == CEL_UNORDERED) return CEL_EQ_SOFT_ERR;
    uint32_t side = femu_cel_bound_side(form, femu_cel_sign(cmp));
    below = below || side == 1U;
    above = above || side == 2U;
    at_lower = at_lower || side == 3U;
    at_upper = at_upper || side == 4U;
  }
  if (!ranged) return CEL_EQ_SOFT_ERR;
  uint32_t answer = femu_cel_bound_answer((uint32_t)op, below, above, at_lower, at_upper);
  return answer == 2U ? CEL_EQ_SOFT_ERR : (answer == 1U ? CEL_EQ_TRUE : CEL_EQ_FALSE);
}

/* Equality where at least one side stands for several values (reference `eval.rs` `partial_map_relation`): false when
 * no value it stands for equals the other side, true only for a range of one value, a soft error otherwise. */
static int cel_abstract_equal(const femu_cel_val_t *a, const femu_cel_val_t *b, uint32_t *steps) {
  if (!femu_cel_abstract_kind((uint32_t)a->kind)) return cel_abstract_equal(b, a, steps);
  if (femu_cel_abstract_kind((uint32_t)b->kind)) return CEL_EQ_SOFT_ERR;
  if (a->kind == FEMU_CEL_VAL_BOUNDED) return cel_bounded_relation(a, CEL_BOP_EQ, b, steps);
  if (a->kind == FEMU_CEL_VAL_PARTIAL_MAP_EXCLUDING) {
    int excluded = cel_bounded_relation(a->u.diff_v.rhs_map, CEL_BOP_EQ, b, steps);
    if (excluded != CEL_EQ_SOFT_ERR) return excluded;
    a = a->u.diff_v.lhs_map;
  }
  if (a->kind != FEMU_CEL_VAL_PARTIAL_MAP && a->kind != FEMU_CEL_VAL_QUERY_DATA) return CEL_EQ_SOFT_ERR;
  if (b->kind != FEMU_CEL_VAL_MAP) return CEL_EQ_FALSE;
  for (size_t i = 0U; i < a->u.map_v.count; i++) {
    const femu_cel_val_t *other = cel_map_lookup(b, a->u.map_v.entries[i].key);
    if (other == NULL) return CEL_EQ_FALSE;
    int eq = cel_strict_equal(a->u.map_v.entries[i].val, other, steps);
    if (eq == CEL_EQ_HARD_ERR || eq == CEL_EQ_FALSE) return eq;
  }
  return CEL_EQ_SOFT_ERR;
}

/* Container element equality (`eval.rs:5562`: `[1] == [1.0]` is `false`) */
static int cel_strict_equal(const femu_cel_val_t *a, const femu_cel_val_t *b, uint32_t *steps) {
  if (++(*steps) > CEL_EQ_MAX_STEPS) return CEL_EQ_HARD_ERR;
  if (a->kind == FEMU_CEL_VAL_HARD_ERR || b->kind == FEMU_CEL_VAL_HARD_ERR) return CEL_EQ_HARD_ERR;
  if (a->kind == FEMU_CEL_VAL_SOFT_ERR || b->kind == FEMU_CEL_VAL_SOFT_ERR) return CEL_EQ_SOFT_ERR;
  if (femu_cel_abstract_kind((uint32_t)a->kind) || femu_cel_abstract_kind((uint32_t)b->kind)) return cel_abstract_equal(a, b, steps);
  switch (femu_cel_strict_form((uint32_t)a->kind, (uint32_t)b->kind)) {
    case 1U:
      return CEL_EQ_TRUE;
    case 2U:
      return a->u.bool_v == b->u.bool_v ? CEL_EQ_TRUE : CEL_EQ_FALSE;
    case 3U:
      return a->u.int_v == b->u.int_v ? CEL_EQ_TRUE : CEL_EQ_FALSE;
    case 4U:
      return (!isnan(a->u.float_v) && !isnan(b->u.float_v) && a->u.float_v == b->u.float_v) ? CEL_EQ_TRUE : CEL_EQ_FALSE;
    case 5U:
      return femu_slice_eq(a->u.slice_v, b->u.slice_v) ? CEL_EQ_TRUE : CEL_EQ_FALSE;
    case 6U:
      return a->u.fragment_u16 == b->u.fragment_u16 ? CEL_EQ_TRUE : CEL_EQ_FALSE;
    case 7U:
      return femu_i128_eq(a->u.time_ns, b->u.time_ns) ? CEL_EQ_TRUE : CEL_EQ_FALSE;
    case 8U:
      return (a->u.latlng_v.latitude == b->u.latlng_v.latitude &&
              a->u.latlng_v.longitude == b->u.latlng_v.longitude) ? CEL_EQ_TRUE : CEL_EQ_FALSE;
    case 9U:
      if (a->u.path_v.count != b->u.path_v.count) return CEL_EQ_FALSE;
      for (size_t i = 0U; i < a->u.path_v.count; i++) {
        if (!femu_slice_eq(a->u.path_v.segs[i], b->u.path_v.segs[i])) return CEL_EQ_FALSE;
      }
      return CEL_EQ_TRUE;
    case 10U: {
      if (a->u.list_v.count != b->u.list_v.count) return CEL_EQ_FALSE;
      bool saw_soft = false;
      for (size_t i = 0U; i < a->u.list_v.count; i++) {
        int r = cel_strict_equal(&a->u.list_v.items[i], &b->u.list_v.items[i], steps);
        if (r == CEL_EQ_HARD_ERR) return CEL_EQ_HARD_ERR;
        if (r == CEL_EQ_SOFT_ERR) saw_soft = true;
        else if (r == CEL_EQ_FALSE) return CEL_EQ_FALSE;
      }
      return saw_soft ? CEL_EQ_SOFT_ERR : CEL_EQ_TRUE;
    }
    case 11U:
      return cel_values_equal(a, b, steps);
    case 12U: {
      if (a->u.map_v.count != b->u.map_v.count) return CEL_EQ_FALSE;
      bool saw_soft = false;
      for (size_t i = 0U; i < a->u.map_v.count; i++) {
        const femu_cel_val_t *other = cel_map_lookup(b, a->u.map_v.entries[i].key);
        if (other == NULL) return CEL_EQ_FALSE;
        int r = cel_strict_equal(a->u.map_v.entries[i].val, other, steps);
        if (r == CEL_EQ_HARD_ERR) return CEL_EQ_HARD_ERR;
        if (r == CEL_EQ_SOFT_ERR) saw_soft = true;
        else if (r == CEL_EQ_FALSE) return CEL_EQ_FALSE;
      }
      return saw_soft ? CEL_EQ_SOFT_ERR : CEL_EQ_TRUE;
    }
    case 13U:
      return cel_map_diff_equal(a, b, steps);
    default:
      return CEL_EQ_FALSE;
  }
}

static int cel_values_equal(const femu_cel_val_t *a, const femu_cel_val_t *b, uint32_t *steps) {
  uint32_t local_steps = 0U;
  if (steps == NULL) steps = &local_steps;
  if (++(*steps) > CEL_EQ_MAX_STEPS) return CEL_EQ_HARD_ERR;
  if (a->kind == FEMU_CEL_VAL_HARD_ERR || b->kind == FEMU_CEL_VAL_HARD_ERR) return CEL_EQ_HARD_ERR;
  if (a->kind == FEMU_CEL_VAL_SOFT_ERR || b->kind == FEMU_CEL_VAL_SOFT_ERR) return CEL_EQ_SOFT_ERR;
  if (femu_cel_abstract_kind((uint32_t)a->kind) || femu_cel_abstract_kind((uint32_t)b->kind)) return cel_abstract_equal(a, b, steps);
  uint32_t route = femu_cel_equal_route((uint32_t)a->kind, (uint32_t)b->kind);
  if (route == 0U) {
    int cmp = 0;
    return (cel_cmp_numbers(a, b, &cmp) && cmp == 0) ? CEL_EQ_TRUE : CEL_EQ_FALSE;
  }
  if (route == 1U) {
    if (a->u.list_v.count != b->u.list_v.count) return CEL_EQ_FALSE;
    bool outer_soft = false;
    for (size_t i = 0U; i < a->u.list_v.count; i++) {
      bool hit = false;
      bool elem_soft = false;
      for (size_t j = 0U; j < b->u.list_v.count; j++) {
        int r = cel_values_equal(&a->u.list_v.items[i], &b->u.list_v.items[j], steps);
        if (r == CEL_EQ_HARD_ERR) return CEL_EQ_HARD_ERR;
        if (r == CEL_EQ_TRUE) {
          hit = true;
          break;
        }
        if (r == CEL_EQ_SOFT_ERR) elem_soft = true;
      }
      if (!hit) {
        if (elem_soft) outer_soft = true;
        else return CEL_EQ_FALSE;
      }
    }
    return outer_soft ? CEL_EQ_SOFT_ERR : CEL_EQ_TRUE;
  }
  return cel_strict_equal(a, b, steps);
}

/* Whether one of the items of a (partial) list equals `item`: true, a hard error, or false for "not known to". */
static int cel_list_holds(const femu_cel_val_t *list, const femu_cel_val_t *item) {
  for (size_t i = 0U; i < list->u.list_v.count; i++) {
    int eq = cel_values_equal(&list->u.list_v.items[i], item, NULL);
    if (eq == CEL_EQ_HARD_ERR || eq == CEL_EQ_TRUE) return eq;
  }
  return CEL_EQ_FALSE;
}

/* The order of two values: -1, 0, 1 or CEL_UNORDERED; false when CEL does not order them. */
static bool cel_compare_ord(const femu_cel_val_t *a, const femu_cel_val_t *b, int *out_cmp) {
  /* Only numbers, strings, bytes, timestamps and durations are ordered: `[1, 2] < [1, 3]`
   * and `false < true` raise (`eval.rs:5782`, `comparison-018`). */
  uint32_t order = femu_cel_order_class((uint32_t)a->kind, (uint32_t)b->kind);
  if (order == 0U) return false;
  if (order == 1U) {
    if (!cel_cmp_numbers(a, b, out_cmp)) *out_cmp = CEL_UNORDERED;
    return true;
  }
  /* Ordered comparison requires well-formed UTF-8 strings (`eval.rs:5787`). */
  if (order == 2U && (cel_text_has_lone_unit(a->u.slice_v.ptr, a->u.slice_v.len) || cel_text_has_lone_unit(b->u.slice_v.ptr, b->u.slice_v.len))) return false;
  if (order == 4U) {
    *out_cmp = (int)femu_i128_cmp(a->u.time_ns, b->u.time_ns);
    return true;
  }
  if (order == 2U) {
    /* Java's `String.compareTo` compares UTF-16 code units, so a supplementary character precedes U+E000..U+FFFF. */
    *out_cmp = femu_rtdb_utf16_cmp(a->u.slice_v.ptr, a->u.slice_v.len, b->u.slice_v.ptr, b->u.slice_v.len);
    return true;
  }
  *out_cmp = femu_cel_sign(femu_slice_cmp(a->u.slice_v, b->u.slice_v));
  return true;
}

/* UTF-16 indexing & slicing (`FemuCelSpec_cel_valid_utf16_slice`, `eval.rs:6385-6459`). */
static femu_cel_val_t cel_utf16_slice_op(femu_slice_t s,
                                         int64_t lo64,
                                         int64_t hi64,
                                         bool is_single_index,
                                         bool production,
                                         femu_arena_t *arena) {
  size_t total_units = 0U;
  if (s.len > 0U && !cel_text_utf16_units(s.ptr, s.len, &total_units)) {
    return make_soft_err();
  }
  if (is_single_index) {
    if (lo64 < 0LL || (uint64_t)lo64 >= (uint64_t)total_units) {
      return make_soft_err();
    }
    hi64 = lo64 + 1LL;
  } else {
    if (lo64 < 0LL || hi64 < 0LL ||
        (uint64_t)lo64 > UINT32_MAX || (uint64_t)hi64 > UINT32_MAX) {
      return make_soft_err();
    }
    if (!FemuCelSpec_cel_valid_utf16_slice(
            (uint32_t)total_units, (uint32_t)lo64, (uint32_t)hi64)) {
      return make_soft_err();
    }
  }

  size_t want_lo = (size_t)lo64;
  size_t want_hi = (size_t)hi64;
  if (want_lo == want_hi) {
    return make_str_val(femu_slice_from_bytes((const uint8_t *)"", 0U));
  }

  if (s.len > SIZE_MAX - 8U) return make_hard_err();
  uint8_t *out = (uint8_t *)femu_arena_alloc(arena, s.len + 8U);
  if (out == NULL) return make_hard_err();
  bool split_lo = false, split_hi = false;
  size_t lo = femu_cel_utf16_edge(s.ptr, s.len, 0U, want_lo, &split_lo);
  size_t begin = split_lo ? lo + 4U : lo;
  size_t remaining = want_hi - want_lo - (split_lo ? 1U : 0U);
  size_t end = femu_cel_utf16_edge(s.ptr, s.len, begin, remaining, &split_hi);

  /* Keep the uncut bytes intact. Only the two endpoints can need a new three-byte WTF-8 encoding. */
  if (production && (split_lo || split_hi)) {
    if (want_hi - want_lo != 1U) return make_soft_err();
    return make_fragment_val(femu_cel_cut_unit(s.ptr, split_lo ? lo : end, split_lo));
  }
  size_t out_len = 0U;
  if (split_lo) out_len = femu_cel_utf8_put(out, femu_cel_cut_unit(s.ptr, lo, true));
  if (begin < end) {
    memcpy(out + out_len, s.ptr + begin, end - begin);
    out_len += end - begin;
  }
  if (split_hi) out_len += femu_cel_utf8_put(out + out_len, femu_cel_cut_unit(s.ptr, end, false));
  return make_str_val(femu_slice_from_bytes(out, out_len));
}

static femu_cel_val_t build_dedup_set(const femu_cel_val_t *src_items,
                                      size_t count,
                                      femu_arena_t *arena) {
  femu_cel_val_t *arr = NULL;
  if (count > 0U) {
    uint64_t bytes = femu_cel_array_bytes(count, sizeof(femu_cel_val_t), (uint64_t)SIZE_MAX);
    arr = bytes == 0U ? NULL : (femu_cel_val_t *)femu_arena_alloc(arena, (size_t)bytes);
    if (arr == NULL) return make_hard_err();
  }
  size_t ucnt = 0U;
  for (size_t i = 0U; i < count; i++) {
    bool dup = false;
    for (size_t j = 0U; j < ucnt; j++) {
      int eq = cel_values_equal(&arr[j], &src_items[i], NULL);
      if (eq == CEL_EQ_HARD_ERR) return make_hard_err();
      if (eq == CEL_EQ_SOFT_ERR) return make_soft_err();
      if (eq == CEL_EQ_TRUE) {
        dup = true;
        break;
      }
    }
    if (!dup) {
      arr[ucnt++] = src_items[i];
    }
  }
  femu_cel_val_t res;
  memset(&res, 0, sizeof(res));
  res.kind = FEMU_CEL_VAL_SET;
  res.u.list_v.items = arr;
  res.u.list_v.count = ucnt;
  return res;
}

static femu_slice_t format_path_canonical(const femu_cel_val_t *pv, femu_arena_t *arena) {
  uint64_t total = 0U;
  for (size_t i = 0U; i < pv->u.path_v.count; i++) {
    total = femu_cel_path_len_add(total, pv->u.path_v.segs[i].len, (uint64_t)SIZE_MAX);
  }
  if (total == (uint64_t)SIZE_MAX) return femu_slice_from_bytes(NULL, 0U);
  if (total == 0U) total = 1U;
  uint8_t *buf = (uint8_t *)femu_arena_alloc(arena, (size_t)total);
  if (buf == NULL) return femu_slice_from_bytes(NULL, 0U);
  if (pv->u.path_v.count == 0U) {
    buf[0] = '/';
    return femu_slice_from_bytes(buf, 1U);
  }
  size_t pos = 0U;
  for (size_t i = 0U; i < pv->u.path_v.count; i++) {
    buf[pos++] = '/';
    if (pv->u.path_v.segs[i].len > 0U) {
      memcpy(buf + pos, pv->u.path_v.segs[i].ptr, pv->u.path_v.segs[i].len);
      pos += pv->u.path_v.segs[i].len;
    }
  }
  return femu_slice_from_bytes(buf, pos);
}

static int cel_kv_ptr_cmp(const void *lhs, const void *rhs) {
  const femu_cel_kv_t *a = *(const femu_cel_kv_t *const *)lhs;
  const femu_cel_kv_t *b = *(const femu_cel_kv_t *const *)rhs;
  return femu_slice_cmp(a->key, b->key);
}

/* The entries of a non-empty map in byte order of their keys; `NULL` when out of memory */
static const femu_cel_kv_t **cel_map_entries_by_key(const femu_cel_val_t *m, femu_arena_t *arena) {
  size_t cnt = m->u.map_v.count;
  const femu_cel_kv_t **sorted =
      (const femu_cel_kv_t **)femu_arena_alloc(arena, cnt * sizeof(const femu_cel_kv_t *));
  if (sorted == NULL) return NULL;
  for (size_t i = 0U; i < cnt; i++) sorted[i] = &m->u.map_v.entries[i];
  qsort(sorted, cnt, sizeof(sorted[0]), cel_kv_ptr_cmp);
  return sorted;
}

static uint64_t cel_f64_bits(double d) {
  uint64_t bits = 0U;
  memcpy(&bits, &d, sizeof(bits));
  return bits;
}

/* The double nearest a literal femu_cel_hex_float took. */
static double cel_hex_double(const uint8_t *text, size_t len) {
  uint64_t mant = 0U;
  int64_t scale = 0;
  bool fraction = false;
  size_t at = 2U;
  for (; at < len && text[at] != 'p' && text[at] != 'P'; at++) {
    if (text[at] == '.') {
      fraction = true;
      continue;
    }
    uint64_t next = femu_cel_hex_append(mant, femu_cel_hex_digit(text[at]));
    bool held = mant < (1ULL << 56U);
    mant = next;
    if (held && fraction) scale -= 4;
    if (!held && !fraction) scale += 4;
  }
  at++;
  bool negative = text[at] == '-';
  if (negative || text[at] == '+') at++;
  int64_t exponent = 0;
  for (; at < len; at++) exponent = femu_cel_exponent_append(exponent, (uint8_t)(text[at] - '0'));
  scale += negative ? -exponent : exponent;
  uint32_t excess = femu_cel_hex_excess(mant, scale);
  scale += (int64_t)excess;
  /* Rounded to 53 bits already, so ldexp is exact or overflows to infinity. */
  return ldexp((double)femu_cel_nearest_even(mant, 1ULL << excess), scale > 2000 ? 2000 : scale < -2000 ? -2000 : (int)scale);
}

/* `float(string)` reads what Java's `Double.parseDouble` does: a trimmed, optionally signed `NaN`, `Infinity`, decimal
 * or hexadecimal literal, the literals with an optional type suffix. False when it is no double. */
static bool cel_parse_java_double(femu_slice_t s, double *out) {
  size_t at = femu_cel_trim_start(s.ptr, s.len);
  size_t end = femu_cel_trim_end(s.ptr, s.len, at);
  bool negative = at < end && s.ptr[at] == '-';
  if (negative || (at < end && s.ptr[at] == '+')) at++;
  const uint8_t *text = s.ptr + at;
  uint8_t kind = femu_cel_java_double_kind(text, end - at);
  if (kind == 0U) return false;
  double value = kind == 1U ? NAN : INFINITY;
  if (kind == 3U) {
    size_t len = femu_cel_java_suffix_start(text, end - at);
    if (femu_cel_hex_float(text, len)) {
      value = cel_hex_double(text, len);
    } else if (!femu_parse_f64(text, len, &value)) {
      return false;
    }
  }
  *out = negative ? -value : value;
  return true;
}

/* `string(x)` (`eval.rs:5820` `convert("string", ..)`), also what `join` does to each member */
static femu_cel_val_t cel_stringify(femu_arena_t *arena, const femu_cel_val_t *v) {
  switch (femu_cel_stringify_form((uint32_t)v->kind)) {
    case 0U:
      if (cel_text_has_lone_unit(v->u.slice_v.ptr, v->u.slice_v.len)) return make_soft_err();
      return *v;
    case 1U:
      return make_str_val(femu_slice_from_cstr(v->u.bool_v ? "true" : "false"));
    case 2U:
      return make_str_val(femu_slice_from_cstr("null"));
    case 3U: {
      char buf[32];
      int n = snprintf(buf, sizeof(buf), "%lld", (long long)v->u.int_v);
      femu_slice_t text = arena_dup_slice(arena, (const uint8_t *)buf, (size_t)n);
      return text.ptr == NULL ? make_hard_err() : make_str_val(text);
    }
    case 4U: {
      /* Production writes a float as Java's `Double.toString` does: `2.0`, `1.0E7`, `Infinity`. */
      char buf[FEMU_RTDB_JAVA_DOUBLE_MAX_BYTES];
      size_t n = femu_rtdb_java_double(v->u.float_v, buf);
      if (n == 0U) return make_hard_err();
      femu_slice_t text = arena_dup_slice(arena, (const uint8_t *)buf, n);
      return text.ptr == NULL ? make_hard_err() : make_str_val(text);
    }
    case 5U: {
      femu_slice_t text = format_path_canonical(v, arena);
      return text.ptr == NULL ? make_hard_err() : make_str_val(text);
    }
    default:
      return make_soft_err();
  }
}

/* --- Bounded Non-Recursive Bytecode VM --- */

#define CEL_VM_MAX_VAL_STACK  512U
#define CEL_VM_MAX_CALL_STACK 64U
#define CEL_VM_MAX_DOC_CACHE  32U

typedef enum {
  LET_STATE_LAZY = 0,
  LET_STATE_EVALUATING = 1,
  LET_STATE_RESOLVED = 2
} cel_let_state_t;

typedef struct {
  femu_slice_t name;
  cel_let_state_t state;
  uint32_t entry_pc;
  uint32_t visible_lets;
  femu_cel_val_t val;
} cel_let_slot_t;

typedef struct {
  bool is_let_thunk;
  uint32_t fn_id;
  uint32_t return_pc;
  uint32_t target_frame_idx;
  uint32_t target_let_idx;
  uint32_t visible_lets;
  uint32_t param_count;
  femu_slice_t param_names[FEMU_CEL_MAX_FN_ARGS];
  femu_cel_val_t param_vals[FEMU_CEL_MAX_FN_ARGS];
  uint32_t let_count;
  cel_let_slot_t lets[FEMU_CEL_MAX_LET_BINDINGS];
  /* Captured outer match bindings at function definition depth */
  uint32_t cap_bind_count;
} cel_vm_frame_t;

typedef struct {
  femu_slice_t name;
  femu_cel_val_t val;
} cel_named_binding_t;

typedef struct {
  femu_slice_t canonical_path;
  bool has_slot[2]; /* `[0]` = before write (`get`/`exists`), `[1]` = after write (`getAfter`/`existsAfter`) */
  bool exists[2];
  femu_cel_val_t doc_val[2];
} cel_doc_cache_entry_t;

typedef struct {
  const femu_cel_program_t *rs;
  const femu_cel_eval_req_t *req;
  femu_arena_t *arena;

  femu_cel_val_t req_map;
  femu_cel_val_t res_val;
  bool absent_resource_used;

  cel_named_binding_t match_binds[FEMU_CEL_MAX_PATH_CAPTURES + 4U];
  uint32_t match_bind_count;

  uint32_t expr_used;
  uint32_t expr_max;
  uint32_t doc_reads_used;
  uint32_t doc_reads_max;
  /* Keep only the last get path, stopping at the first missing document in this allow. */
  femu_slice_t trace_get;
  bool trace_invalid;
  bool trace_missing;
  /* The hard error being unwound is the document-access budget (`RULES-DOC-ACCESS-*`), which ends only its allow. */
  bool doc_budget_hit;
  /* An allow ran out of the document-access budget: the request is refused unless a later allow grants it. */
  bool doc_budget_raised;
  cel_doc_cache_entry_t doc_cache[CEL_VM_MAX_DOC_CACHE];

  femu_cel_val_t vstack[CEL_VM_MAX_VAL_STACK];
  uint32_t vsp;

  cel_vm_frame_t cstack[CEL_VM_MAX_CALL_STACK];
  uint32_t csp;
  uint32_t user_call_depth, max_call_depth;
} cel_vm_t;

static femu_cel_val_t eval_doc_access(cel_vm_t *vm,
                                      const femu_cel_val_t *path_arg,
                                      bool after_write,
                                      bool want_exists_bool, uint32_t trace_operand) {
  if (path_arg->kind != FEMU_CEL_VAL_PATH) {
    return make_soft_err();
  }
  /* Reject unaddressable segments before canonicalization can alias a different document. */
  if (path_arg->u.path_v.count != 0U && path_arg->u.path_v.segs == NULL) return make_soft_err();
  for (size_t i = 0U; i < path_arg->u.path_v.count; i++) {
    femu_slice_t segment = path_arg->u.path_v.segs[i];
    if (segment.len == 0U || memchr(segment.ptr, '/', segment.len) != NULL) {
      if (!want_exists_bool && vm->req->service == FEMU_CEL_SERVICE_STORAGE && !vm->trace_missing) {
        vm->trace_get = (femu_slice_t){0};
        vm->trace_invalid = true;
      }
      return want_exists_bool ? make_bool_val(false) : (femu_cel_val_t){.kind = FEMU_CEL_VAL_NULL};
    }
  }
  /* Not a read: a path that is no document is refused before it is charged or cached (`eval.rs` `read_document`). */
  if (vm->req->non_document_access_fails && vm->req->service == FEMU_CEL_SERVICE_FIRESTORE) {
    const femu_slice_t *segs = path_arg->u.path_v.segs;
    size_t count = path_arg->u.path_v.count;
    if (count < 5U || segs == NULL || vm->req->path_segs == NULL || vm->req->path_seg_count < 2U) return make_soft_err();
    femu_slice_t db = vm->req->path_segs[1];
    if (!cel_is_request_database_document(count, segs[0].ptr, segs[0].len, segs[1].ptr, segs[1].len,
                                           segs[2].ptr, segs[2].len, db.ptr, db.len)) return make_soft_err();
  }
  femu_slice_t cpath = format_path_canonical(path_arg, vm->arena);
  if (cpath.ptr == NULL) return make_hard_err();

  if (vm->req->service == FEMU_CEL_SERVICE_STORAGE && !want_exists_bool && !vm->trace_missing) {
    vm->trace_get = femu_slice_from_cstr("<dynamic>");
    if (trace_operand != UINT32_MAX) {
      const cel_const_t *label = &vm->rs->consts[trace_operand];
      vm->trace_get = femu_slice_from_bytes(label->u.ptr, label->len);
    }
  }
  uint32_t slot = after_write ? 1U : 0U;
  cel_doc_cache_entry_t *found_entry = NULL;
  /* `RULES-DOC-ACCESS` counts distinct document paths: `get(p)` and `getAfter(p)` share 1 access (`eval.rs:4020`)! */
  for (uint32_t i = 0U; i < vm->doc_reads_used && i < CEL_VM_MAX_DOC_CACHE; i++) {
    if (femu_slice_eq(vm->doc_cache[i].canonical_path, cpath)) {
      found_entry = &vm->doc_cache[i];
      if (found_entry->has_slot[slot]) {
        if (want_exists_bool) return make_bool_val(found_entry->exists[slot]);
        return found_entry->exists[slot] ? found_entry->doc_val[slot]
                                         : (femu_cel_val_t){.kind = FEMU_CEL_VAL_NULL};
      }
      break;
    }
  }

  uint32_t next_reads = vm->doc_reads_used;
  if (found_entry == NULL) {
    if (!femu_cel_budget_charge(vm->doc_reads_used, 1U, vm->doc_reads_max, &next_reads)) {
      vm->doc_budget_hit = true;
      return make_hard_err();
    }
  }

  bool exists = false;
  femu_cel_val_t dval;
  memset(&dval, 0, sizeof(dval));
  dval.kind = FEMU_CEL_VAL_NULL;

  if (vm->req->doc_lookup != NULL) {
    if (!vm->req->doc_lookup(
            vm->req->doc_lookup_ctx, cpath, after_write, vm->arena, &exists, &dval)) {
      return make_hard_err();
    }
  }

  if (found_entry == NULL && vm->doc_reads_used < CEL_VM_MAX_DOC_CACHE) {
    found_entry = &vm->doc_cache[vm->doc_reads_used];
    memset(found_entry, 0, sizeof(*found_entry));
    found_entry->canonical_path = cpath;
  }
  if (found_entry != NULL) {
    found_entry->has_slot[slot] = true;
    found_entry->exists[slot] = exists;
    found_entry->doc_val[slot] = dval;
  }
  vm->doc_reads_used = next_reads;

  if (want_exists_bool) return make_bool_val(exists);
  return exists ? dval : (femu_cel_val_t){.kind = FEMU_CEL_VAL_NULL};
}

static femu_cel_val_t eval_global_builtin(cel_vm_t *vm,
                                          femu_slice_t name,
                                          const femu_cel_val_t *args,
                                          uint16_t argc) {
  if (femu_slice_eq(name, femu_slice_from_cstr("exists")) && argc == 1U) {
    if (vm->req->service != FEMU_CEL_SERVICE_FIRESTORE) return make_soft_err();
    return eval_doc_access(vm, &args[0], false, true, UINT32_MAX);
  }
  if (femu_slice_eq(name, femu_slice_from_cstr("get")) && argc == 1U) {
    if (vm->req->service != FEMU_CEL_SERVICE_FIRESTORE) return make_soft_err();
    return eval_doc_access(vm, &args[0], false, false, UINT32_MAX);
  }
  if (femu_slice_eq(name, femu_slice_from_cstr("existsAfter")) && argc == 1U) {
    if (vm->req->service != FEMU_CEL_SERVICE_FIRESTORE) return make_soft_err();
    return eval_doc_access(vm, &args[0], true, true, UINT32_MAX);
  }
  if (femu_slice_eq(name, femu_slice_from_cstr("getAfter")) && argc == 1U) {
    if (vm->req->service != FEMU_CEL_SERVICE_FIRESTORE) return make_soft_err();
    return eval_doc_access(vm, &args[0], true, false, UINT32_MAX);
  }
  /* `debug(x)` is `x` (`eval.rs:5090`); a user function of that name is resolved before */
  if (femu_slice_eq(name, femu_slice_from_cstr("debug"))) {
    return argc == 1U ? args[0] : make_soft_err();
  }
  if (femu_slice_eq(name, femu_slice_from_cstr("int")) && argc == 1U) {
    if (args[0].kind == FEMU_CEL_VAL_INT) return args[0];
    if (args[0].kind == FEMU_CEL_VAL_FLOAT) {
      /* Java's narrowing cast: truncates, NaN is 0 and the rest stays within the ends of `long`. */
      return make_int_val(femu_cel_f64_to_i64(cel_f64_bits(args[0].u.float_v), false));
    }
    if (args[0].kind == FEMU_CEL_VAL_STRING) {
      /* Rust `i64::from_str`: an optional sign, then digits only (`eval.rs:5808`) */
      int64_t v = 0;
      if (!femu_cel_int_text(args[0].u.slice_v.ptr, args[0].u.slice_v.len, &v)) return make_soft_err();
      return make_int_val(v);
    }
    return make_soft_err();
  }
  if (femu_slice_eq(name, femu_slice_from_cstr("float")) && argc == 1U) {
    if (args[0].kind == FEMU_CEL_VAL_FLOAT) return args[0];
    if (args[0].kind == FEMU_CEL_VAL_INT) return make_float_val((double)args[0].u.int_v);
    if (args[0].kind == FEMU_CEL_VAL_STRING) {
      double dv = 0.0;
      return cel_parse_java_double(args[0].u.slice_v, &dv) ? make_float_val(dv) : make_soft_err();
    }
    return make_soft_err();
  }
  /* There is no `bool()` conversion: `bool('true')` raises (`eval.rs:5094`, `string-037`) */
  if (femu_slice_eq(name, femu_slice_from_cstr("string")) && argc == 1U) {
    return cel_stringify(vm->arena, &args[0]);
  }
  if (femu_slice_eq(name, femu_slice_from_cstr("path")) && argc == 1U) {
    /* Split on `/` and drop the empty segments, wherever they are (`eval.rs:5826`) */
    if (args[0].kind != FEMU_CEL_VAL_STRING || cel_text_has_lone_unit(args[0].u.slice_v.ptr, args[0].u.slice_v.len)) {
      return make_soft_err();
    }
    femu_slice_t s = args[0].u.slice_v;
    femu_slice_t tmp_segs[FEMU_CEL_MAX_PATH_SEGS];
    size_t cnt = 0U;
    size_t i = 0U;
    while (i < s.len) {
      size_t start = i;
      i = femu_cel_slash_end(s.ptr, s.len, i);
      if (i > start) {
        if (cnt >= FEMU_CEL_MAX_PATH_SEGS) return make_soft_err();
        tmp_segs[cnt++] = femu_slice_from_bytes(s.ptr + start, i - start);
      }
      if (i < s.len) i++;
    }
    femu_slice_t *arr = NULL;
    if (cnt > 0U) {
      arr = (femu_slice_t *)femu_arena_alloc(vm->arena, cnt * sizeof(femu_slice_t));
      if (arr == NULL) return make_hard_err();
      memcpy(arr, tmp_segs, cnt * sizeof(femu_slice_t));
    }
    femu_cel_val_t pv;
    memset(&pv, 0, sizeof(pv));
    pv.kind = FEMU_CEL_VAL_PATH;
    pv.u.path_v.segs = arr;
    pv.u.path_v.count = cnt;
    return pv;
  }
  return make_soft_err();
}

static femu_cel_val_t eval_method_call(cel_vm_t *vm,
                                       const femu_cel_val_t *recv,
                                       femu_slice_t mname,
                                       const femu_cel_val_t *args,
                                       uint16_t argc,
                                       uint32_t method_operand) {
  /* Namespace calls (`math.*`, `hashing.*`, `duration.*`, `timestamp.*`, `latlng.*`, `firestore.*`) */
  if (recv->kind == FEMU_CEL_VAL_NAMESPACE) {
    switch (recv->u.ns_id) {
      case CEL_NS_MATH: {
        if (argc == 1U && femu_slice_eq(mname, femu_slice_from_cstr("abs"))) {
          if (args[0].kind == FEMU_CEL_VAL_INT) {
            if (!femu_cel_i64_neg_safe(args[0].u.int_v)) return make_soft_err();
            return make_int_val(args[0].u.int_v < 0LL ? -args[0].u.int_v : args[0].u.int_v);
          }
          if (args[0].kind == FEMU_CEL_VAL_FLOAT) return make_float_val(fabs(args[0].u.float_v));
          return make_soft_err();
        }
        if (argc == 1U && (args[0].kind == FEMU_CEL_VAL_INT || args[0].kind == FEMU_CEL_VAL_FLOAT)) {
          double v = (args[0].kind == FEMU_CEL_VAL_INT) ? (double)args[0].u.int_v : args[0].u.float_v;
          if (femu_slice_eq(mname, femu_slice_from_cstr("isNaN"))) {
            return make_bool_val(args[0].kind == FEMU_CEL_VAL_FLOAT && isnan(v));
          }
          /* There is no `math.isInfinite` (`eval.rs:4227`, `math-012`). `ceil` and `floor`
           * answer a float whatever they are given (`eval.rs:4178`). */
          if (femu_slice_eq(mname, femu_slice_from_cstr("ceil"))) {
            return make_float_val(ceil(v));
          }
          if (femu_slice_eq(mname, femu_slice_from_cstr("floor"))) {
            return make_float_val(floor(v));
          }
          /* Alone among them `round` answers an int, and a half goes towards positive
           * infinity: `math.round(-1.5)` is -1. This is Java's `Math.round`: exact, NaN is 0, and a magnitude past
           * `long` stays at its end. */
          if (femu_slice_eq(mname, femu_slice_from_cstr("round"))) {
            return make_int_val(femu_cel_f64_to_i64(cel_f64_bits(v), true));
          }
          if (femu_slice_eq(mname, femu_slice_from_cstr("sqrt"))) {
            return make_float_val(sqrt(v));
          }
        }
        if (argc == 2U && femu_slice_eq(mname, femu_slice_from_cstr("pow"))) {
          if ((args[0].kind != FEMU_CEL_VAL_INT && args[0].kind != FEMU_CEL_VAL_FLOAT) ||
              (args[1].kind != FEMU_CEL_VAL_INT && args[1].kind != FEMU_CEL_VAL_FLOAT)) {
            return make_soft_err();
          }
          double x = args[0].kind == FEMU_CEL_VAL_INT ? (double)args[0].u.int_v : args[0].u.float_v;
          double y = args[1].kind == FEMU_CEL_VAL_INT ? (double)args[1].u.int_v : args[1].u.float_v;
          return make_float_val(pow(x, y));
        }
        return make_soft_err();
      }
      case CEL_NS_HASHING: {
        bool valid_hash_arg = argc == 1U &&
            (args[0].kind == FEMU_CEL_VAL_BYTES ||
             (args[0].kind == FEMU_CEL_VAL_STRING && !cel_text_has_lone_unit(args[0].u.slice_v.ptr, args[0].u.slice_v.len)));
        if (valid_hash_arg && femu_slice_eq(mname, femu_slice_from_cstr("sha256"))) {
          uint8_t *dig = (uint8_t *)femu_arena_alloc(vm->arena, 32U);
          if (dig == NULL) return make_hard_err();
          femu_sha256(args[0].u.slice_v, dig);
          femu_cel_val_t bv;
          memset(&bv, 0, sizeof(bv));
          bv.kind = FEMU_CEL_VAL_BYTES;
          bv.u.slice_v = femu_slice_from_bytes(dig, 32U);
          return bv;
        }
        if (valid_hash_arg && femu_slice_eq(mname, femu_slice_from_cstr("md5"))) {
          uint8_t *dig = (uint8_t *)femu_arena_alloc(vm->arena, FEMU_MD5_DIGEST_BYTES);
          if (dig == NULL) return make_hard_err();
          femu_md5(args[0].u.slice_v, dig);
          femu_cel_val_t bv;
          memset(&bv, 0, sizeof(bv));
          bv.kind = FEMU_CEL_VAL_BYTES;
          bv.u.slice_v = femu_slice_from_bytes(dig, FEMU_MD5_DIGEST_BYTES);
          return bv;
        }
        bool is_crc32 = femu_slice_eq(mname, femu_slice_from_cstr("crc32"));
        if (valid_hash_arg && (is_crc32 || femu_slice_eq(mname, femu_slice_from_cstr("crc32c")))) {
          /* The checksums come back little-endian: `hashing.crc32('abc')` prints as
           * `C2412435` where the checksum itself is `0x352441C2` (`eval.rs:4219`). */
          uint32_t crc = is_crc32 ? femu_crc32_ieee(args[0].u.slice_v)
                                  : femu_crc32c(args[0].u.slice_v);
          uint8_t *b4 = (uint8_t *)femu_arena_alloc(vm->arena, 4U);
          if (b4 == NULL) return make_hard_err();
          b4[0] = (uint8_t)(crc & 0xFFU);
          b4[1] = (uint8_t)((crc >> 8U) & 0xFFU);
          b4[2] = (uint8_t)((crc >> 16U) & 0xFFU);
          b4[3] = (uint8_t)((crc >> 24U) & 0xFFU);
          femu_cel_val_t bv;
          memset(&bv, 0, sizeof(bv));
          bv.kind = FEMU_CEL_VAL_BYTES;
          bv.u.slice_v = femu_slice_from_bytes(b4, 4U);
          return bv;
        }
        return make_soft_err();
      }
      case CEL_NS_DURATION: {
        if (argc == 2U && femu_slice_eq(mname, femu_slice_from_cstr("value")) &&
            args[0].kind == FEMU_CEL_VAL_INT && args[1].kind == FEMU_CEL_VAL_STRING) {
          int64_t mag = args[0].u.int_v;
          femu_slice_t u = args[1].u.slice_v;
          if (u.len == 0U) return make_soft_err();
          int64_t mult = femu_cel_duration_scale(u.ptr, u.len);
          if (mult == 0) return make_soft_err();
          femu_cel_val_t dv;
          memset(&dv, 0, sizeof(dv));
          dv.kind = FEMU_CEL_VAL_DURATION;
          dv.u.time_ns = femu_cel_product(mag, mult);
          return dv;
        }
        if (argc == 4U && femu_slice_eq(mname, femu_slice_from_cstr("time")) &&
            args[0].kind == FEMU_CEL_VAL_INT && args[1].kind == FEMU_CEL_VAL_INT &&
            args[2].kind == FEMU_CEL_VAL_INT && args[3].kind == FEMU_CEL_VAL_INT) {
          femu_cel_val_t dv;
          memset(&dv, 0, sizeof(dv));
          dv.kind = FEMU_CEL_VAL_DURATION;
          dv.u.time_ns = femu_cel_duration_time(args[0].u.int_v, args[1].u.int_v, args[2].u.int_v, args[3].u.int_v);
          return dv;
        }
        if (argc == 1U && femu_slice_eq(mname, femu_slice_from_cstr("abs")) &&
            args[0].kind == FEMU_CEL_VAL_DURATION) {
          if (args[0].u.time_ns.hi >= 0LL) return args[0];
          femu_i128_t neg;
          if (!femu_i128_checked_sub(femu_i128_zero(), args[0].u.time_ns, &neg)) {
            return make_soft_err();
          }
          femu_cel_val_t dv = args[0];
          dv.u.time_ns = neg;
          return dv;
        }
        return make_soft_err();
      }
      case CEL_NS_TIMESTAMP: {
        if (argc == 1U && femu_slice_eq(mname, femu_slice_from_cstr("value")) &&
            args[0].kind == FEMU_CEL_VAL_INT) {
          femu_i128_t ts;
          if (!femu_i128_from_millis_checked(args[0].u.int_v, &ts)) return make_soft_err();
          femu_cel_val_t tv;
          memset(&tv, 0, sizeof(tv));
          tv.kind = FEMU_CEL_VAL_TIMESTAMP;
          tv.u.time_ns = ts;
          return tv;
        }
        if (argc == 3U && femu_slice_eq(mname, femu_slice_from_cstr("date")) &&
            args[0].kind == FEMU_CEL_VAL_INT && args[1].kind == FEMU_CEL_VAL_INT &&
            args[2].kind == FEMU_CEL_VAL_INT) {
          int64_t yr = args[0].u.int_v;
          int64_t mo = args[1].u.int_v;
          int64_t dy = args[2].u.int_v;
          if (yr < 1LL || yr > 9999LL || mo < 1LL || mo > 12LL || dy < 1LL) {
            return make_soft_err();
          }
          uint32_t dim = femu_days_in_month_u32((uint32_t)yr, (uint32_t)mo);
          if ((uint64_t)dy > (uint64_t)dim) return make_soft_err();
          int64_t days = femu_days_from_civil(yr, (uint32_t)mo, (uint32_t)dy);
          femu_cel_val_t tv;
          memset(&tv, 0, sizeof(tv));
          tv.kind = FEMU_CEL_VAL_TIMESTAMP;
          tv.u.time_ns = femu_i128_from_sec_nanos(days * 86400LL, 0U);
          return tv;
        }
        return make_soft_err();
      }
      case CEL_NS_LATLNG: {
        if (argc == 2U && femu_slice_eq(mname, femu_slice_from_cstr("value"))) {
          if ((args[0].kind != FEMU_CEL_VAL_INT && args[0].kind != FEMU_CEL_VAL_FLOAT) ||
              (args[1].kind != FEMU_CEL_VAL_INT && args[1].kind != FEMU_CEL_VAL_FLOAT)) {
            return make_soft_err();
          }
          double lat = args[0].kind == FEMU_CEL_VAL_INT ? (double)args[0].u.int_v : args[0].u.float_v;
          double lng = args[1].kind == FEMU_CEL_VAL_INT ? (double)args[1].u.int_v : args[1].u.float_v;
          if (isnan(lat) || isnan(lng) || lat < -90.0 || lat > 90.0 || lng < -180.0 || lng > 180.0) {
            return make_soft_err();
          }
          femu_cel_val_t lv;
          memset(&lv, 0, sizeof(lv));
          lv.kind = FEMU_CEL_VAL_LATLNG;
          lv.u.latlng_v.latitude = lat;
          lv.u.latlng_v.longitude = lng;
          return lv;
        }
        return make_soft_err();
      }
      case CEL_NS_FIRESTORE: {
        if (vm->req->service != FEMU_CEL_SERVICE_STORAGE) return make_soft_err();
        if (argc == 1U && femu_slice_eq(mname, femu_slice_from_cstr("get"))) {
          femu_cel_val_t value = eval_doc_access(vm, &args[0], false, false, method_operand);
          vm->trace_missing |= value.kind == FEMU_CEL_VAL_NULL;
          return value;
        }
        if (argc == 1U && femu_slice_eq(mname, femu_slice_from_cstr("exists"))) {
          return eval_doc_access(vm, &args[0], false, true, UINT32_MAX);
        }
        return make_soft_err();
      }
      default:
        return make_soft_err();
    }
  }

  /* `Fragment(u16)` methods: only `.size()` (always 1) is accepted (`eval.rs:5947`). */
  if (recv->kind == FEMU_CEL_VAL_FRAGMENT) {
    if (argc == 0U && femu_slice_eq(mname, femu_slice_from_cstr("size"))) {
      return make_int_val(1LL);
    }
    return make_soft_err();
  }

  /* String methods */
  if (recv->kind == FEMU_CEL_VAL_STRING) {
    femu_slice_t s = recv->u.slice_v;
    if (argc == 0U && femu_slice_eq(mname, femu_slice_from_cstr("size"))) {
      size_t units = 0U;
      if (s.len > 0U && !cel_text_utf16_units(s.ptr, s.len, &units)) return make_soft_err();
      return make_int_val((int64_t)units);
    }
    if (argc == 0U && femu_slice_eq(mname, femu_slice_from_cstr("lower"))) {
      uint8_t *dst = (uint8_t *)femu_arena_alloc(vm->arena, s.len == 0U ? 1U : s.len);
      if (dst == NULL) return make_hard_err();
      for (size_t i = 0U; i < s.len; i++) {
        uint8_t b = s.ptr[i];
        dst[i] = (b >= 'A' && b <= 'Z') ? (uint8_t)(b + 32U) : b;
      }
      return make_str_val(femu_slice_from_bytes(dst, s.len));
    }
    if (argc == 0U && femu_slice_eq(mname, femu_slice_from_cstr("upper"))) {
      uint8_t *dst = (uint8_t *)femu_arena_alloc(vm->arena, s.len == 0U ? 1U : s.len);
      if (dst == NULL) return make_hard_err();
      for (size_t i = 0U; i < s.len; i++) {
        uint8_t b = s.ptr[i];
        dst[i] = (b >= 'a' && b <= 'z') ? (uint8_t)(b - 32U) : b;
      }
      return make_str_val(femu_slice_from_bytes(dst, s.len));
    }
    if (argc == 0U && femu_slice_eq(mname, femu_slice_from_cstr("trim"))) {
      if (cel_text_has_lone_unit(s.ptr, s.len)) return make_soft_err();
      /* Java's `String.trim`: only characters up to U+0020 go, so U+00A0 and U+3000 stay. */
      size_t lo = femu_cel_trim_start(s.ptr, s.len);
      size_t hi = femu_cel_trim_end(s.ptr, s.len, lo);
      return make_str_val(femu_slice_from_bytes(s.ptr + lo, hi - lo));
    }
    if (argc == 0U && femu_slice_eq(mname, femu_slice_from_cstr("toUtf8"))) {
      if (cel_text_has_lone_unit(s.ptr, s.len)) return make_soft_err();
      femu_cel_val_t bv;
      memset(&bv, 0, sizeof(bv));
      bv.kind = FEMU_CEL_VAL_BYTES;
      bv.u.slice_v = s;
      return bv;
    }
    /* Reference `eval.rs:5365-5447`:
     * - Production (`lone_surrogates_production`): rejects lone surrogates in `matches()` pattern
     *   (while allowing them in `matches()` subject, e.g. `"\ud83d".matches(".")`), and rejects any
     *   lone surrogate in `replace()` or `split()`.
     * - Official (emulator): matches lone surrogate units via WTF-8 regex APIs.
     * - In `split()`, empty matches before a surrogate pair cut the pair in both profiles: Production
     *   turns a single cut half into `Fragment` and fails a cut part mixed with other text. */
    if (argc == 1U && femu_slice_eq(mname, femu_slice_from_cstr("matches")) &&
        args[0].kind == FEMU_CEL_VAL_STRING) {
      bool production = vm->rs->lone_surrogates_production;
      if (production && cel_text_has_lone_unit(args[0].u.slice_v.ptr, args[0].u.slice_v.len)) {
        return make_soft_err();
      }
      femu_re2_prog_t dyn_prog;
      const femu_re2_prog_t *prog = NULL;
      if (method_operand < vm->rs->regex_count) {
        prog = &vm->rs->regexes[method_operand];
      } else {
        femu_re2_err_t compiled = femu_re2_compile_wtf8(args[0].u.slice_v, &dyn_prog);
        if (compiled != FEMU_RE2_OK) return compiled == FEMU_RE2_ERR_OOM ? make_hard_err() : make_soft_err();
        prog = &dyn_prog;
      }
      bool matched = false;
      femu_re2_err_t rerr = femu_re2_is_full_match_wtf8(prog, s, &matched);
      if (prog == &dyn_prog) femu_re2_destroy(&dyn_prog);
      if (rerr == FEMU_RE2_ERR_OOM) return make_hard_err();
      if (rerr != FEMU_RE2_OK) return make_soft_err();
      return make_bool_val(matched);
    }
    if (argc == 2U && femu_slice_eq(mname, femu_slice_from_cstr("replace")) &&
        args[0].kind == FEMU_CEL_VAL_STRING && args[1].kind == FEMU_CEL_VAL_STRING) {
      bool production = vm->rs->lone_surrogates_production;
      if (production && (cel_text_has_lone_unit(s.ptr, s.len) || cel_text_has_lone_unit(args[0].u.slice_v.ptr, args[0].u.slice_v.len) ||
                         cel_text_has_lone_unit(args[1].u.slice_v.ptr, args[1].u.slice_v.len))) {
        return make_soft_err();
      }
      femu_re2_prog_t dyn_prog;
      femu_re2_err_t compiled = femu_re2_compile_wtf8(args[0].u.slice_v, &dyn_prog);
      if (compiled != FEMU_RE2_OK) return compiled == FEMU_RE2_ERR_OOM ? make_hard_err() : make_soft_err();
      femu_slice_t rep_out;
      femu_re2_err_t rerr = femu_re2_replace_all_wtf8(&dyn_prog, s, args[1].u.slice_v, vm->arena, &rep_out);
      femu_re2_destroy(&dyn_prog);
      if (rerr == FEMU_RE2_ERR_OOM) return make_hard_err();
      if (rerr != FEMU_RE2_OK) return make_soft_err();
      femu_slice_t norm;
      if (!cel_normalize_wtf8(rep_out, vm->arena, &norm)) return make_hard_err();
      return make_str_val(norm);
    }
    if (argc == 1U && femu_slice_eq(mname, femu_slice_from_cstr("split")) &&
        args[0].kind == FEMU_CEL_VAL_STRING) {
      bool production = vm->rs->lone_surrogates_production;
      if (production && (cel_text_has_lone_unit(s.ptr, s.len) || cel_text_has_lone_unit(args[0].u.slice_v.ptr, args[0].u.slice_v.len))) {
        return make_soft_err();
      }
      femu_re2_prog_t dyn_prog;
      const femu_re2_prog_t *prog = NULL;
      if (method_operand < vm->rs->regex_count) {
        prog = &vm->rs->regexes[method_operand];
      } else {
        femu_re2_err_t compiled = femu_re2_compile_wtf8(args[0].u.slice_v, &dyn_prog);
        if (compiled != FEMU_RE2_OK) return compiled == FEMU_RE2_ERR_OOM ? make_hard_err() : make_soft_err();
        prog = &dyn_prog;
      }
      femu_slice_t *parts = NULL;
      bool *cuts = NULL;
      size_t pcnt = 0U;
      femu_re2_err_t rerr = femu_re2_split_wtf8(prog, s, vm->arena, &parts, &cuts, &pcnt);
      if (prog == &dyn_prog) femu_re2_destroy(&dyn_prog);
      if (rerr == FEMU_RE2_ERR_OOM) return make_hard_err();
      if (rerr != FEMU_RE2_OK) return make_soft_err();
      femu_cel_val_t *items = (femu_cel_val_t *)femu_arena_alloc(vm->arena, pcnt * sizeof(femu_cel_val_t));
      if (items == NULL) return make_hard_err();
      for (size_t i = 0U; i < pcnt; i++) {
        if (production && cuts[i]) {
          if (parts[i].len == 3U && femu_cel_lone_unit_at(parts[i].ptr, parts[i].len, 0U)) {
            items[i] = make_fragment_val(femu_cel_lone_unit_value(parts[i].ptr, 0U));
          } else {
            return make_soft_err();
          }
        } else {
          items[i] = make_str_val(parts[i]);
        }
      }
      femu_cel_val_t lv;
      memset(&lv, 0, sizeof(lv));
      lv.kind = FEMU_CEL_VAL_LIST;
      lv.u.list_v.items = items;
      lv.u.list_v.count = pcnt;
      return lv;
    }
    return make_soft_err();
  }

  /* Bytes methods */
  if (recv->kind == FEMU_CEL_VAL_BYTES) {
    if (argc == 0U && femu_slice_eq(mname, femu_slice_from_cstr("size"))) {
      return make_int_val((int64_t)recv->u.slice_v.len);
    }
    if (argc == 0U && femu_slice_eq(mname, femu_slice_from_cstr("toBase64"))) {
      /* The URL-safe alphabet, with padding (`hash.rs:33`, `encoding-005`) */
      femu_slice_t b64;
      if (femu_base64_std_encode(recv->u.slice_v, vm->arena, &b64) != FEMU_CRYPTO_OK) {
        return make_hard_err();
      }
      uint8_t *url = (uint8_t *)femu_arena_alloc(vm->arena, b64.len == 0U ? 1U : b64.len);
      if (url == NULL) return make_hard_err();
      for (size_t i = 0U; i < b64.len; i++) {
        uint8_t ch = b64.ptr[i];
        url[i] = ch == '+' ? (uint8_t)'-' : (ch == '/' ? (uint8_t)'_' : ch);
      }
      return make_str_val(femu_slice_from_bytes(url, b64.len));
    }
    if (argc == 0U && femu_slice_eq(mname, femu_slice_from_cstr("toHexString"))) {
      /* Upper case (`hash.rs:40`) */
      static const char k_hex[] = "0123456789ABCDEF";
      size_t n = recv->u.slice_v.len;
      size_t hex_len = 0U;
      if (__builtin_mul_overflow(n, 2U, &hex_len)) return make_hard_err();
      uint8_t *hex = (uint8_t *)femu_arena_alloc(vm->arena, hex_len == 0U ? 1U : hex_len);
      if (hex == NULL) return make_hard_err();
      for (size_t i = 0U; i < n; i++) {
        hex[i * 2U] = (uint8_t)k_hex[recv->u.slice_v.ptr[i] >> 4U];
        hex[i * 2U + 1U] = (uint8_t)k_hex[recv->u.slice_v.ptr[i] & 0x0FU];
      }
      return make_str_val(femu_slice_from_bytes(hex, hex_len));
    }
    return make_soft_err();
  }

  /* List & Set methods */
  if (recv->kind == FEMU_CEL_VAL_LIST || recv->kind == FEMU_CEL_VAL_SET) {
    bool is_set = (recv->kind == FEMU_CEL_VAL_SET);
    if (argc == 0U && femu_slice_eq(mname, femu_slice_from_cstr("size"))) {
      return make_int_val((int64_t)recv->u.list_v.count);
    }
    if (!is_set && argc == 0U && femu_slice_eq(mname, femu_slice_from_cstr("toSet"))) {
      return build_dedup_set(recv->u.list_v.items, recv->u.list_v.count, vm->arena);
    }
    if (!is_set && argc == 1U && femu_slice_eq(mname, femu_slice_from_cstr("join")) &&
        args[0].kind == FEMU_CEL_VAL_STRING && !cel_text_has_lone_unit(args[0].u.slice_v.ptr, args[0].u.slice_v.len)) {
      /* Members are stringified as `string()` does, not required to be strings:
       * `[1, 2].join(',')` is `'1,2'` (`eval.rs:5995`). */
      femu_slice_t sep = args[0].u.slice_v;
      size_t member_count = recv->u.list_v.count;
      femu_slice_t *texts = (femu_slice_t *)femu_arena_alloc(
          vm->arena, (member_count == 0U ? 1U : member_count) * sizeof(femu_slice_t));
      if (texts == NULL) return make_hard_err();
      size_t total = 0U;
      for (size_t i = 0U; i < member_count; i++) {
        femu_cel_val_t text = cel_stringify(vm->arena, &recv->u.list_v.items[i]);
        if (text.kind != FEMU_CEL_VAL_STRING) return text;
        texts[i] = text.u.slice_v;
        if (__builtin_add_overflow(total, texts[i].len, &total) ||
            (i > 0U && __builtin_add_overflow(total, sep.len, &total))) {
          return make_hard_err();
        }
      }
      uint8_t *buf = (uint8_t *)femu_arena_alloc(vm->arena, total == 0U ? 1U : total);
      if (buf == NULL) return make_hard_err();
      size_t pos = 0U;
      for (size_t i = 0U; i < member_count; i++) {
        if (i > 0U && sep.len > 0U) {
          memcpy(buf + pos, sep.ptr, sep.len);
          pos += sep.len;
        }
        femu_slice_t it = texts[i];
        if (it.len > 0U) {
          memcpy(buf + pos, it.ptr, it.len);
          pos += it.len;
        }
      }
      return make_str_val(femu_slice_from_bytes(buf, pos));
    }
    if (argc == 1U &&
        (args[0].kind == FEMU_CEL_VAL_LIST || args[0].kind == FEMU_CEL_VAL_SET)) {
      const femu_cel_val_t *a_items = recv->u.list_v.items;
      size_t a_cnt = recv->u.list_v.count;
      const femu_cel_val_t *b_items = args[0].u.list_v.items;
      size_t b_cnt = args[0].u.list_v.count;

      if (is_set || args[0].kind == FEMU_CEL_VAL_LIST) {
        if (femu_slice_eq(mname, femu_slice_from_cstr("hasAll"))) {
          bool outer_soft = false;
          for (size_t j = 0U; j < b_cnt; j++) {
            bool hit = false;
            bool saw_soft = false;
            for (size_t i = 0U; i < a_cnt; i++) {
              int eq = cel_values_equal(&a_items[i], &b_items[j], NULL);
              if (eq == CEL_EQ_HARD_ERR) return make_hard_err();
              if (eq == CEL_EQ_TRUE) { hit = true; break; }
              if (eq == CEL_EQ_SOFT_ERR) saw_soft = true;
            }
            if (!hit) {
              if (saw_soft) outer_soft = true;
              else return make_bool_val(false);
            }
          }
          return outer_soft ? make_soft_err() : make_bool_val(true);
        }
        if (femu_slice_eq(mname, femu_slice_from_cstr("hasAny"))) {
          bool saw_soft = false;
          for (size_t j = 0U; j < b_cnt; j++) {
            for (size_t i = 0U; i < a_cnt; i++) {
              int eq = cel_values_equal(&a_items[i], &b_items[j], NULL);
              if (eq == CEL_EQ_HARD_ERR) return make_hard_err();
              if (eq == CEL_EQ_TRUE) return make_bool_val(true);
              if (eq == CEL_EQ_SOFT_ERR) saw_soft = true;
            }
          }
          return saw_soft ? make_soft_err() : make_bool_val(false);
        }
        if (femu_slice_eq(mname, femu_slice_from_cstr("hasOnly"))) {
          bool outer_soft = false;
          for (size_t i = 0U; i < a_cnt; i++) {
            bool hit = false;
            bool saw_soft = false;
            for (size_t j = 0U; j < b_cnt; j++) {
              int eq = cel_values_equal(&a_items[i], &b_items[j], NULL);
              if (eq == CEL_EQ_HARD_ERR) return make_hard_err();
              if (eq == CEL_EQ_TRUE) { hit = true; break; }
              if (eq == CEL_EQ_SOFT_ERR) saw_soft = true;
            }
            if (!hit) {
              if (saw_soft) outer_soft = true;
              else return make_bool_val(false);
            }
          }
          return outer_soft ? make_soft_err() : make_bool_val(true);
        }
      }
      if (is_set && args[0].kind == FEMU_CEL_VAL_SET) {
        if (femu_slice_eq(mname, femu_slice_from_cstr("intersection"))) {
          femu_cel_val_t *tmp = (femu_cel_val_t *)femu_arena_alloc(vm->arena, (a_cnt == 0U ? 1U : a_cnt) * sizeof(femu_cel_val_t));
          if (tmp == NULL) return make_hard_err();
          size_t k = 0U;
          for (size_t i = 0U; i < a_cnt; i++) {
            for (size_t j = 0U; j < b_cnt; j++) {
              int eq = cel_values_equal(&a_items[i], &b_items[j], NULL);
              if (eq == CEL_EQ_HARD_ERR) return make_hard_err();
              if (eq == CEL_EQ_SOFT_ERR) return make_soft_err();
              if (eq == CEL_EQ_TRUE) { tmp[k++] = a_items[i]; break; }
            }
          }
          return build_dedup_set(tmp, k, vm->arena);
        }
        if (femu_slice_eq(mname, femu_slice_from_cstr("union"))) {
          size_t tot = 0U;
          if (__builtin_add_overflow(a_cnt, b_cnt, &tot)) return make_hard_err();
          uint64_t bytes = femu_cel_array_bytes(tot == 0U ? 1U : tot, sizeof(femu_cel_val_t), (uint64_t)SIZE_MAX);
          femu_cel_val_t *tmp = bytes == 0U ? NULL : (femu_cel_val_t *)femu_arena_alloc(vm->arena, (size_t)bytes);
          if (tmp == NULL) return make_hard_err();
          if (a_cnt > 0U) memcpy(tmp, a_items, a_cnt * sizeof(femu_cel_val_t));
          if (b_cnt > 0U) memcpy(tmp + a_cnt, b_items, b_cnt * sizeof(femu_cel_val_t));
          return build_dedup_set(tmp, tot, vm->arena);
        }
        if (femu_slice_eq(mname, femu_slice_from_cstr("difference"))) {
          femu_cel_val_t *tmp = (femu_cel_val_t *)femu_arena_alloc(vm->arena, (a_cnt == 0U ? 1U : a_cnt) * sizeof(femu_cel_val_t));
          if (tmp == NULL) return make_hard_err();
          size_t k = 0U;
          for (size_t i = 0U; i < a_cnt; i++) {
            bool hit = false;
            for (size_t j = 0U; j < b_cnt; j++) {
              int eq = cel_values_equal(&a_items[i], &b_items[j], NULL);
              if (eq == CEL_EQ_HARD_ERR) return make_hard_err();
              if (eq == CEL_EQ_SOFT_ERR) return make_soft_err();
              if (eq == CEL_EQ_TRUE) { hit = true; break; }
            }
            if (!hit) tmp[k++] = a_items[i];
          }
          return build_dedup_set(tmp, k, vm->arena);
        }
      }
      if (!is_set && args[0].kind == FEMU_CEL_VAL_LIST &&
          femu_slice_eq(mname, femu_slice_from_cstr("removeAll"))) {
        femu_cel_val_t *tmp = (femu_cel_val_t *)femu_arena_alloc(vm->arena, (a_cnt == 0U ? 1U : a_cnt) * sizeof(femu_cel_val_t));
        if (tmp == NULL) return make_hard_err();
        size_t k = 0U;
        for (size_t i = 0U; i < a_cnt; i++) {
          bool hit = false;
          for (size_t j = 0U; j < b_cnt; j++) {
            int eq = cel_values_equal(&a_items[i], &b_items[j], NULL);
            if (eq == CEL_EQ_HARD_ERR) return make_hard_err();
            if (eq == CEL_EQ_SOFT_ERR) return make_soft_err();
            if (eq == CEL_EQ_TRUE) { hit = true; break; }
          }
          if (!hit) tmp[k++] = a_items[i];
        }
        femu_cel_val_t lv;
        memset(&lv, 0, sizeof(lv));
        lv.kind = FEMU_CEL_VAL_LIST;
        lv.u.list_v.items = tmp;
        lv.u.list_v.count = k;
        return lv;
      }
      if (!is_set && args[0].kind == FEMU_CEL_VAL_LIST &&
          femu_slice_eq(mname, femu_slice_from_cstr("concat"))) {
        size_t tot = 0U;
        if (__builtin_add_overflow(a_cnt, b_cnt, &tot)) return make_hard_err();
        uint64_t bytes = femu_cel_array_bytes(tot == 0U ? 1U : tot, sizeof(femu_cel_val_t), (uint64_t)SIZE_MAX);
        femu_cel_val_t *tmp = bytes == 0U ? NULL : (femu_cel_val_t *)femu_arena_alloc(vm->arena, (size_t)bytes);
        if (tmp == NULL) return make_hard_err();
        if (a_cnt > 0U) memcpy(tmp, a_items, a_cnt * sizeof(femu_cel_val_t));
        if (b_cnt > 0U) memcpy(tmp + a_cnt, b_items, b_cnt * sizeof(femu_cel_val_t));
        femu_cel_val_t lv;
        memset(&lv, 0, sizeof(lv));
        lv.kind = FEMU_CEL_VAL_LIST;
        lv.u.list_v.items = tmp;
        lv.u.list_v.count = tot;
        return lv;
      }
    }
    return make_soft_err();
  }

  /* A list known in part proves only what its known items do (reference `eval.rs` 5881-5918). */
  if (recv->kind == FEMU_CEL_VAL_PARTIAL_LIST) {
    bool any = femu_slice_eq(mname, femu_slice_from_cstr("hasAny"));
    if (argc != 1U || args[0].kind != FEMU_CEL_VAL_LIST || (!any && !femu_slice_eq(mname, femu_slice_from_cstr("hasAll")))) {
      return make_soft_err();
    }
    size_t known = 0U;
    for (size_t j = 0U; j < args[0].u.list_v.count; j++) {
      int held = cel_list_holds(recv, &args[0].u.list_v.items[j]);
      if (held == CEL_EQ_HARD_ERR) return make_hard_err();
      if (held == CEL_EQ_TRUE) known++;
    }
    return known > 0U && (any || known == args[0].u.list_v.count) ? make_bool_val(true) : make_soft_err();
  }

  if (recv->kind == FEMU_CEL_VAL_QUERY_DATA) {
    if ((argc == 0U && (femu_slice_eq(mname, femu_slice_from_cstr("keys")) || femu_slice_eq(mname, femu_slice_from_cstr("size")))) ||
        (argc == 2U && femu_slice_eq(mname, femu_slice_from_cstr("get")) && args[0].kind == FEMU_CEL_VAL_STRING &&
         !femu_cel_abstract_kind((uint32_t)args[1].kind))) {
      femu_cel_val_t closed = *recv;
      closed.kind = FEMU_CEL_VAL_MAP;
      return eval_method_call(vm, &closed, mname, args, argc, method_operand);
    }
    return make_soft_err();
  }

  /* Partial Map methods (used for query constraint authorization) */
  if (recv->kind == FEMU_CEL_VAL_PARTIAL_MAP || recv->kind == FEMU_CEL_VAL_PARTIAL_MAP_EXCLUDING) {
    if (argc == 2U && femu_slice_eq(mname, femu_slice_from_cstr("get")) &&
        args[0].kind == FEMU_CEL_VAL_STRING &&
        !cel_text_has_lone_unit(args[0].u.slice_v.ptr, args[0].u.slice_v.len)) {
      const femu_cel_val_t *found = cel_map_lookup(recv, args[0].u.slice_v);
      return found != NULL ? *found : make_soft_err();
    }
    return make_soft_err();
  }

  /* Map methods */
  if (recv->kind == FEMU_CEL_VAL_MAP) {
    if (argc == 0U && femu_slice_eq(mname, femu_slice_from_cstr("size"))) {
      return make_int_val((int64_t)recv->u.map_v.count);
    }
    /* A map is ordered by key (a `BTreeMap` in `value.rs`), so `keys()` and `values()` list
     * in byte order of the keys: `{'b': 2, 'a': 1}.keys() == ['a', 'b']` (`map-003`). */
    if (argc == 0U && femu_slice_eq(mname, femu_slice_from_cstr("keys"))) {
      size_t cnt = recv->u.map_v.count;
      femu_cel_val_t *items = NULL;
      if (cnt > 0U) {
        const femu_cel_kv_t **sorted = cel_map_entries_by_key(recv, vm->arena);
        items = (femu_cel_val_t *)femu_arena_alloc(vm->arena, cnt * sizeof(femu_cel_val_t));
        if (sorted == NULL || items == NULL) return make_hard_err();
        for (size_t i = 0U; i < cnt; i++) items[i] = make_str_val(sorted[i]->key);
      }
      femu_cel_val_t lv;
      memset(&lv, 0, sizeof(lv));
      lv.kind = FEMU_CEL_VAL_LIST;
      lv.u.list_v.items = items;
      lv.u.list_v.count = cnt;
      return lv;
    }
    if (argc == 0U && femu_slice_eq(mname, femu_slice_from_cstr("values"))) {
      size_t cnt = recv->u.map_v.count;
      femu_cel_val_t *items = NULL;
      if (cnt > 0U) {
        const femu_cel_kv_t **sorted = cel_map_entries_by_key(recv, vm->arena);
        items = (femu_cel_val_t *)femu_arena_alloc(vm->arena, cnt * sizeof(femu_cel_val_t));
        if (sorted == NULL || items == NULL) return make_hard_err();
        for (size_t i = 0U; i < cnt; i++) items[i] = *sorted[i]->val;
      }
      femu_cel_val_t lv;
      memset(&lv, 0, sizeof(lv));
      lv.kind = FEMU_CEL_VAL_LIST;
      lv.u.list_v.items = items;
      lv.u.list_v.count = cnt;
      return lv;
    }
    if (argc == 2U && femu_slice_eq(mname, femu_slice_from_cstr("get"))) {
      if (args[0].kind == FEMU_CEL_VAL_STRING && !cel_text_has_lone_unit(args[0].u.slice_v.ptr, args[0].u.slice_v.len)) {
        const femu_cel_val_t *found = cel_map_lookup(recv, args[0].u.slice_v);
        return found != NULL ? *found : args[1];
      }
      if (args[0].kind == FEMU_CEL_VAL_LIST) {
        const femu_cel_val_t *cur = recv;
        for (size_t i = 0U; i < args[0].u.list_v.count; i++) {
          if (args[0].u.list_v.items[i].kind != FEMU_CEL_VAL_STRING ||
              cel_text_has_lone_unit(args[0].u.list_v.items[i].u.slice_v.ptr, args[0].u.list_v.items[i].u.slice_v.len)) {
            return make_soft_err();
          }
          /* The default stands only for a key known to be missing. */
          if (cur != NULL && femu_cel_abstract_kind((uint32_t)cur->kind)) return make_soft_err();
          if (cur == NULL || cur->kind != FEMU_CEL_VAL_MAP) return args[1];
          cur = cel_map_lookup(cur, args[0].u.list_v.items[i].u.slice_v);
        }
        return cur != NULL ? *cur : args[1];
      }
      return make_soft_err();
    }
    if (argc == 1U && femu_slice_eq(mname, femu_slice_from_cstr("diff")) &&
        args[0].kind == FEMU_CEL_VAL_MAP) {
      femu_cel_val_t *mcopy = (femu_cel_val_t *)femu_arena_alloc(vm->arena, 2U * sizeof(femu_cel_val_t));
      if (mcopy == NULL) return make_hard_err();
      mcopy[0] = *recv;
      mcopy[1] = args[0];
      femu_cel_val_t dv;
      memset(&dv, 0, sizeof(dv));
      dv.kind = FEMU_CEL_VAL_MAP_DIFF;
      dv.u.diff_v.lhs_map = &mcopy[0];
      dv.u.diff_v.rhs_map = &mcopy[1];
      return dv;
    }
    return make_soft_err();
  }

  /* MapDiff methods: `affectedKeys`, `addedKeys`, `removedKeys`, `changedKeys`, `unchangedKeys` */
  if (recv->kind == FEMU_CEL_VAL_MAP_DIFF && argc == 0U) {
    const femu_cel_val_t *lm = recv->u.diff_v.lhs_map;
    const femu_cel_val_t *rm = recv->u.diff_v.rhs_map;
    size_t max_k = lm->u.map_v.count + rm->u.map_v.count;
    femu_cel_val_t *keys = (femu_cel_val_t *)femu_arena_alloc(vm->arena, (max_k == 0U ? 1U : max_k) * sizeof(femu_cel_val_t));
    if (keys == NULL) return make_hard_err();
    size_t k = 0U;

    bool want_added = femu_slice_eq(mname, femu_slice_from_cstr("addedKeys")) ||
                      femu_slice_eq(mname, femu_slice_from_cstr("affectedKeys"));
    bool want_removed = femu_slice_eq(mname, femu_slice_from_cstr("removedKeys")) ||
                        femu_slice_eq(mname, femu_slice_from_cstr("affectedKeys"));
    bool want_changed = femu_slice_eq(mname, femu_slice_from_cstr("changedKeys")) ||
                        femu_slice_eq(mname, femu_slice_from_cstr("affectedKeys"));
    bool want_unchanged = femu_slice_eq(mname, femu_slice_from_cstr("unchangedKeys"));

    if (!want_added && !want_removed && !want_changed && !want_unchanged) {
      return make_soft_err();
    }

    /* Note: `a.diff(b)` treats `a` as new/target and `b` as old/baseline in Security Rules (`request.resource.data.diff(resource.data)`) */
    for (size_t i = 0U; i < lm->u.map_v.count; i++) {
      femu_slice_t key = lm->u.map_v.entries[i].key;
      const femu_cel_val_t *lv = lm->u.map_v.entries[i].val;
      const femu_cel_val_t *rv = cel_map_lookup(rm, key);
      if (rv == NULL) {
        if (want_added) keys[k++] = make_str_val(key);
      } else {
        int eq = cel_values_equal(lv, rv, NULL);
        if (eq == CEL_EQ_HARD_ERR) return make_hard_err();
        if (eq == CEL_EQ_SOFT_ERR) return make_soft_err();
        if (eq == CEL_EQ_TRUE) {
          if (want_unchanged) keys[k++] = make_str_val(key);
        } else {
          if (want_changed) keys[k++] = make_str_val(key);
        }
      }
    }
    if (want_removed) {
      for (size_t j = 0U; j < rm->u.map_v.count; j++) {
        femu_slice_t key = rm->u.map_v.entries[j].key;
        if (cel_map_lookup(lm, key) == NULL) {
          keys[k++] = make_str_val(key);
        }
      }
    }
    return build_dedup_set(keys, k, vm->arena);
  }

  /* `path.bind(map)` fills the `{name}` segments of a path. A placeholder needs a string or
   * int value, and every binding has to be used (`eval.rs:6104`). */
  if (recv->kind == FEMU_CEL_VAL_PATH) {
    if (argc != 1U || !femu_slice_eq(mname, femu_slice_from_cstr("bind")) ||
        args[0].kind != FEMU_CEL_VAL_MAP) {
      return make_soft_err();
    }
    const femu_cel_val_t *bindings = &args[0];
    size_t seg_count = recv->u.path_v.count;
    size_t binding_count = bindings->u.map_v.count;
    femu_slice_t *bound = (femu_slice_t *)femu_arena_alloc(
        vm->arena, (seg_count == 0U ? 1U : seg_count) * sizeof(femu_slice_t));
    bool *used = (bool *)femu_arena_alloc(vm->arena, binding_count == 0U ? 1U : binding_count);
    if (bound == NULL || used == NULL) return make_hard_err();
    memset(used, 0, binding_count == 0U ? 1U : binding_count);
    for (size_t i = 0U; i < seg_count; i++) {
      femu_slice_t seg = recv->u.path_v.segs[i];
      if (seg.len < 3U || seg.ptr[0] != '{' || seg.ptr[seg.len - 1U] != '}') {
        bound[i] = seg; /* `{}` is an ordinary segment */
        continue;
      }
      femu_slice_t placeholder = femu_slice_from_bytes(seg.ptr + 1U, seg.len - 2U);
      const femu_cel_val_t *value = NULL;
      for (size_t k = 0U; k < binding_count; k++) {
        if (femu_slice_eq(bindings->u.map_v.entries[k].key, placeholder)) {
          value = bindings->u.map_v.entries[k].val;
          used[k] = true;
          break;
        }
      }
      if (value == NULL ||
          (value->kind != FEMU_CEL_VAL_STRING && value->kind != FEMU_CEL_VAL_INT)) {
        return make_soft_err();
      }
      femu_cel_val_t text = cel_stringify(vm->arena, value);
      if (text.kind != FEMU_CEL_VAL_STRING) return text;
      bound[i] = text.u.slice_v;
    }
    for (size_t k = 0U; k < binding_count; k++) {
      if (!used[k]) return make_soft_err();
    }
    femu_cel_val_t pv;
    memset(&pv, 0, sizeof(pv));
    pv.kind = FEMU_CEL_VAL_PATH;
    pv.u.path_v.segs = bound;
    pv.u.path_v.count = seg_count;
    return pv;
  }

  /* Timestamp and duration methods share the Euclidean split, including the full range of duration.value(). */
  if ((recv->kind == FEMU_CEL_VAL_TIMESTAMP || recv->kind == FEMU_CEL_VAL_DURATION) && argc == 0U) {
    int64_t days = 0;
    uint64_t within = 0U;
    bool fits = split_timestamp_utc(recv->u.time_ns.hi, recv->u.time_ns.lo, &days, &within);
    if (femu_slice_eq(mname, femu_slice_from_cstr("seconds"))) {
      return make_int_val(femu_cel_epoch_units(fits, days, within, false));
    }
    if (femu_slice_eq(mname, femu_slice_from_cstr("nanos"))) return make_int_val((int64_t)(within % 1000000000U));
    if (recv->kind == FEMU_CEL_VAL_DURATION) return make_soft_err();
    if (femu_slice_eq(mname, femu_slice_from_cstr("toMillis"))) {
      return make_int_val(femu_cel_epoch_units(fits, days, within, true));
    }
    if (femu_slice_eq(mname, femu_slice_from_cstr("hours"))) return make_int_val((int64_t)(within / 3600000000000ULL));
    if (femu_slice_eq(mname, femu_slice_from_cstr("minutes"))) return make_int_val((int64_t)(within / 60000000000ULL % 60U));
    if (femu_slice_eq(mname, femu_slice_from_cstr("date"))) {
      femu_cel_val_t tv = {0};
      tv.kind = FEMU_CEL_VAL_TIMESTAMP;
      if (!femu_i128_checked_sub(recv->u.time_ns, femu_i128_from_i64((int64_t)within), &tv.u.time_ns)) return make_soft_err();
      return tv;
    }
    if (femu_slice_eq(mname, femu_slice_from_cstr("time"))) {
      femu_cel_val_t dv = {0};
      dv.kind = FEMU_CEL_VAL_DURATION;
      dv.u.time_ns = femu_i128_from_i64((int64_t)within);
      return dv;
    }
    int64_t day = 0;
    int64_t shift = femu_cel_calendar_shift(days, &day);
    if (femu_slice_eq(mname, femu_slice_from_cstr("dayOfWeek"))) return make_int_val((day + 3LL) % 7LL + 1LL);
    int64_t yr = 0;
    uint32_t mo = 0U, dy = 0U;
    femu_civil_from_days(day, &yr, &mo, &dy);
    if (femu_slice_eq(mname, femu_slice_from_cstr("year"))) return make_int_val(yr + shift);
    if (femu_slice_eq(mname, femu_slice_from_cstr("month"))) return make_int_val((int64_t)mo);
    if (femu_slice_eq(mname, femu_slice_from_cstr("day"))) return make_int_val((int64_t)dy);
    if (femu_slice_eq(mname, femu_slice_from_cstr("dayOfYear"))) {
      return make_int_val(day - femu_days_from_civil(yr, 1U, 1U) + 1LL);
    }
  }

  /* LatLng methods */
  if (recv->kind == FEMU_CEL_VAL_LATLNG) {
    if (argc == 0U && femu_slice_eq(mname, femu_slice_from_cstr("latitude"))) {
      return make_float_val(recv->u.latlng_v.latitude);
    }
    if (argc == 0U && femu_slice_eq(mname, femu_slice_from_cstr("longitude"))) {
      return make_float_val(recv->u.latlng_v.longitude);
    }
    if (argc == 1U && femu_slice_eq(mname, femu_slice_from_cstr("distance")) &&
        args[0].kind == FEMU_CEL_VAL_LATLNG) {
      #if defined(__clang__)
      #pragma STDC FP_CONTRACT OFF
      #endif
      /* Haversine distance in metres on a sphere of radius 6 371 000 m (`eval.rs:6979`) */
      const double k_rad_per_deg = 3.14159265358979323846 / 180.0;
      double lat1 = recv->u.latlng_v.latitude;
      double lat2 = args[0].u.latlng_v.latitude;
      double p1 = lat1 * k_rad_per_deg;
      double p2 = lat2 * k_rad_per_deg;
      double half_dlat = ((lat2 - lat1) * k_rad_per_deg) / 2.0;
      double half_dlng =
          ((args[0].u.latlng_v.longitude - recv->u.latlng_v.longitude) * k_rad_per_deg) / 2.0;
      double s_dlat = sin(half_dlat);
      double s_dlng = sin(half_dlng);
      double a = (s_dlat * s_dlat) + (cos(p1) * cos(p2)) * (s_dlng * s_dlng);
      return make_float_val(2.0 * 6371000.0 * asin(sqrt(a)));
    }
    return make_soft_err();
  }

  return make_soft_err();
}

/* `v is type` for a value that stands for several (reference `eval.rs` 4576-4632). */
static femu_cel_val_t cel_abstract_is(const femu_cel_val_t *v, cel_is_type_t type) {
  if (v->kind == FEMU_CEL_VAL_PARTIAL_LIST) return type == CEL_IS_LIST ? make_bool_val(true) : make_soft_err();
  if (v->kind == FEMU_CEL_VAL_PARTIAL_MAP || v->kind == FEMU_CEL_VAL_QUERY_DATA ||
      v->kind == FEMU_CEL_VAL_PARTIAL_MAP_EXCLUDING) {
    return type == CEL_IS_MAP ? make_bool_val(true) : make_soft_err();
  }
  for (size_t i = 0U; v->kind == FEMU_CEL_VAL_BOUNDED && i < v->u.map_v.count; i++) {
    const femu_cel_kv_t *bound = &v->u.map_v.entries[i];
    if (femu_cel_bound_form(bound->key.ptr[0], bound->key.len) == 0U) continue;
    uint32_t answer = femu_cel_bound_type((uint32_t)bound->val->kind, (uint32_t)type);
    return answer == 2U ? make_soft_err() : make_bool_val(answer == 1U);
  }
  return make_soft_err();
}

static femu_cel_val_t eval_binop_values(cel_vm_t *vm,
                                        cel_binop_t op,
                                        const femu_cel_val_t *a,
                                        const femu_cel_val_t *b) {
  if (a->kind == FEMU_CEL_VAL_HARD_ERR || b->kind == FEMU_CEL_VAL_HARD_ERR) {
    return make_hard_err();
  }
  if (a->kind == FEMU_CEL_VAL_SOFT_ERR || b->kind == FEMU_CEL_VAL_SOFT_ERR) {
    return make_soft_err();
  }

  if (a->kind == FEMU_CEL_VAL_INT && b->kind == FEMU_CEL_VAL_INT && op >= CEL_BOP_ADD && op <= CEL_BOP_MUL) {
    int64_t out = 0LL;
    if (!femu_cel_integer_calc((uint32_t)op, a->u.int_v, b->u.int_v, &out)) return make_soft_err();
    return make_int_val(out);
  }

  switch (op) {
    case CEL_BOP_EQ: {
      int eq = cel_values_equal(a, b, NULL);
      if (eq == CEL_EQ_HARD_ERR) return make_hard_err();
      if (eq == CEL_EQ_SOFT_ERR) return make_soft_err();
      return make_bool_val(eq == CEL_EQ_TRUE);
    }
    case CEL_BOP_NE: {
      int eq = cel_values_equal(a, b, NULL);
      if (eq == CEL_EQ_HARD_ERR) return make_hard_err();
      if (eq == CEL_EQ_SOFT_ERR) return make_soft_err();
      return make_bool_val(eq == CEL_EQ_FALSE);
    }
    case CEL_BOP_LT:
    case CEL_BOP_LE:
    case CEL_BOP_GT:
    case CEL_BOP_GE: {
      int cmp = 0;
      if (femu_cel_abstract_kind((uint32_t)a->kind) || femu_cel_abstract_kind((uint32_t)b->kind)) {
        bool left = a->kind == FEMU_CEL_VAL_BOUNDED;
        const femu_cel_val_t *bounded = left ? a : b, *c = left ? b : a;
        if (bounded->kind != FEMU_CEL_VAL_BOUNDED || femu_cel_abstract_kind((uint32_t)c->kind)) return make_soft_err();
        uint32_t steps = 0U;
        int r = cel_bounded_relation(bounded, left ? op : (cel_binop_t)femu_cel_mirrored((uint32_t)op), c, &steps);
        return r == CEL_EQ_SOFT_ERR ? make_soft_err() : make_bool_val(r == CEL_EQ_TRUE);
      }
      if (!cel_compare_ord(a, b, &cmp)) return make_soft_err();
      uint32_t relation = op == CEL_BOP_LT ? 0U : op == CEL_BOP_LE ? 1U : op == CEL_BOP_GT ? 2U : 3U;
      return make_bool_val(femu_cel_order_holds(relation, cmp == CEL_UNORDERED, cmp));
    }
    case CEL_BOP_IN: {
      if (b->kind == FEMU_CEL_VAL_LIST || b->kind == FEMU_CEL_VAL_SET) {
        bool saw_soft = false;
        for (size_t i = 0U; i < b->u.list_v.count; i++) {
          int eq = cel_values_equal(a, &b->u.list_v.items[i], NULL);
          if (eq == CEL_EQ_HARD_ERR) return make_hard_err();
          if (eq == CEL_EQ_TRUE) return make_bool_val(true);
          if (eq == CEL_EQ_SOFT_ERR) saw_soft = true;
        }
        return saw_soft ? make_soft_err() : make_bool_val(false);
      }
      if (b->kind == FEMU_CEL_VAL_MAP && a->kind == FEMU_CEL_VAL_STRING &&
          !cel_text_has_lone_unit(a->u.slice_v.ptr, a->u.slice_v.len)) {
        return make_bool_val(cel_map_lookup(b, a->u.slice_v) != NULL);
      }
      if (b->kind == FEMU_CEL_VAL_PARTIAL_LIST) {
        int held = cel_list_holds(b, a);
        if (held == CEL_EQ_HARD_ERR) return make_hard_err();
        return held == CEL_EQ_TRUE ? make_bool_val(true) : make_soft_err();
      }
      if ((b->kind == FEMU_CEL_VAL_PARTIAL_MAP || b->kind == FEMU_CEL_VAL_QUERY_DATA ||
           b->kind == FEMU_CEL_VAL_PARTIAL_MAP_EXCLUDING) &&
          a->kind == FEMU_CEL_VAL_STRING && !cel_text_has_lone_unit(a->u.slice_v.ptr, a->u.slice_v.len)) {
        /* Production answers a key the query does not constrain as absent (`fs-rules-v1/diffs/queries#blocked-nofilter`).
         * Reading that key stays undetermined. */
        if (cel_map_lookup(b, a->u.slice_v) != NULL) return make_bool_val(true);
        return b->kind == FEMU_CEL_VAL_PARTIAL_MAP_EXCLUDING ? make_soft_err() : make_bool_val(false);
      }
      return make_soft_err();
    }
    case CEL_BOP_ADD: {
      if ((a->kind == FEMU_CEL_VAL_INT || a->kind == FEMU_CEL_VAL_FLOAT) &&
          (b->kind == FEMU_CEL_VAL_INT || b->kind == FEMU_CEL_VAL_FLOAT)) {
        double da = a->kind == FEMU_CEL_VAL_INT ? (double)a->u.int_v : a->u.float_v;
        double db = b->kind == FEMU_CEL_VAL_INT ? (double)b->u.int_v : b->u.float_v;
        return make_float_val(da + db);
      }
      if (a->kind == FEMU_CEL_VAL_STRING && b->kind == FEMU_CEL_VAL_STRING) {
        /* A lone high surrogate at the end of `a` and a lone low surrogate at the start of `b`
         * pair into one supplementary scalar (`eval.rs:4982`). */
        size_t alen = a->u.slice_v.len;
        size_t blen = b->u.slice_v.len;
        bool boundary_pair = alen >= 3U && blen >= 3U &&
            a->u.slice_v.ptr[alen - 3U] == 0xEDU &&
            a->u.slice_v.ptr[alen - 2U] >= 0xA0U && a->u.slice_v.ptr[alen - 2U] <= 0xAFU &&
            a->u.slice_v.ptr[alen - 1U] >= 0x80U && a->u.slice_v.ptr[alen - 1U] <= 0xBFU &&
            b->u.slice_v.ptr[0] == 0xEDU &&
            b->u.slice_v.ptr[1] >= 0xB0U && b->u.slice_v.ptr[1] <= 0xBFU &&
            b->u.slice_v.ptr[2] >= 0x80U && b->u.slice_v.ptr[2] <= 0xBFU;
        size_t tot = 0U;
        if (__builtin_add_overflow(alen, blen, &tot)) return make_hard_err();
        if (boundary_pair) tot -= 2U;
        uint8_t *buf = (uint8_t *)femu_arena_alloc(vm->arena, tot == 0U ? 1U : tot);
        if (buf == NULL) return make_hard_err();
        if (boundary_pair) {
          uint32_t hi = femu_cel_lone_unit_value(a->u.slice_v.ptr, alen - 3U);
          uint32_t lo = femu_cel_lone_unit_value(b->u.slice_v.ptr, 0U);
          uint32_t pair_cp = femu_cel_surrogate_pair(hi, lo);
          if (alen > 3U) memcpy(buf, a->u.slice_v.ptr, alen - 3U);
          femu_cel_utf8_put(buf + (alen - 3U), pair_cp);
          if (blen > 3U) memcpy(buf + (alen + 1U), b->u.slice_v.ptr + 3U, blen - 3U);
        } else {
          if (alen > 0U) memcpy(buf, a->u.slice_v.ptr, alen);
          if (blen > 0U) memcpy(buf + alen, b->u.slice_v.ptr, blen);
        }
        return make_str_val(femu_slice_from_bytes(buf, tot));
      }
      if (a->kind == FEMU_CEL_VAL_LIST && b->kind == FEMU_CEL_VAL_LIST) {
        size_t tot = 0U;
        if (__builtin_add_overflow(a->u.list_v.count, b->u.list_v.count, &tot)) return make_hard_err();
        uint64_t bytes = femu_cel_array_bytes(tot == 0U ? 1U : tot, sizeof(femu_cel_val_t), (uint64_t)SIZE_MAX);
        femu_cel_val_t *arr = bytes == 0U ? NULL : (femu_cel_val_t *)femu_arena_alloc(vm->arena, (size_t)bytes);
        if (arr == NULL) return make_hard_err();
        if (a->u.list_v.count > 0U) memcpy(arr, a->u.list_v.items, a->u.list_v.count * sizeof(femu_cel_val_t));
        if (b->u.list_v.count > 0U) memcpy(arr + a->u.list_v.count, b->u.list_v.items, b->u.list_v.count * sizeof(femu_cel_val_t));
        femu_cel_val_t lv;
        memset(&lv, 0, sizeof(lv));
        lv.kind = FEMU_CEL_VAL_LIST;
        lv.u.list_v.items = arr;
        lv.u.list_v.count = tot;
        return lv;
      }
      if (a->kind == FEMU_CEL_VAL_TIMESTAMP && b->kind == FEMU_CEL_VAL_DURATION) {
        femu_i128_t sum;
        if (!femu_i128_checked_add(a->u.time_ns, b->u.time_ns, &sum)) return make_soft_err();
        femu_cel_val_t tv = *a;
        tv.u.time_ns = sum;
        return tv;
      }
      if (a->kind == FEMU_CEL_VAL_DURATION && b->kind == FEMU_CEL_VAL_TIMESTAMP) {
        femu_i128_t sum;
        if (!femu_i128_checked_add(a->u.time_ns, b->u.time_ns, &sum)) return make_soft_err();
        femu_cel_val_t tv = *b;
        tv.u.time_ns = sum;
        return tv;
      }
      if (a->kind == FEMU_CEL_VAL_DURATION && b->kind == FEMU_CEL_VAL_DURATION) {
        femu_i128_t sum;
        if (!femu_i128_checked_add(a->u.time_ns, b->u.time_ns, &sum)) return make_soft_err();
        femu_cel_val_t dv = *a;
        dv.u.time_ns = sum;
        return dv;
      }
      return make_soft_err();
    }
    case CEL_BOP_SUB: {
      if ((a->kind == FEMU_CEL_VAL_INT || a->kind == FEMU_CEL_VAL_FLOAT) &&
          (b->kind == FEMU_CEL_VAL_INT || b->kind == FEMU_CEL_VAL_FLOAT)) {
        double da = a->kind == FEMU_CEL_VAL_INT ? (double)a->u.int_v : a->u.float_v;
        double db = b->kind == FEMU_CEL_VAL_INT ? (double)b->u.int_v : b->u.float_v;
        return make_float_val(da - db);
      }
      if (a->kind == FEMU_CEL_VAL_TIMESTAMP && b->kind == FEMU_CEL_VAL_DURATION) {
        femu_i128_t diff;
        if (!femu_i128_checked_sub(a->u.time_ns, b->u.time_ns, &diff)) return make_soft_err();
        femu_cel_val_t tv = *a;
        tv.u.time_ns = diff;
        return tv;
      }
      if (a->kind == FEMU_CEL_VAL_TIMESTAMP && b->kind == FEMU_CEL_VAL_TIMESTAMP) {
        femu_i128_t diff;
        if (!femu_i128_checked_sub(a->u.time_ns, b->u.time_ns, &diff)) return make_soft_err();
        femu_cel_val_t dv;
        memset(&dv, 0, sizeof(dv));
        dv.kind = FEMU_CEL_VAL_DURATION;
        dv.u.time_ns = diff;
        return dv;
      }
      if (a->kind == FEMU_CEL_VAL_DURATION && b->kind == FEMU_CEL_VAL_DURATION) {
        femu_i128_t diff;
        if (!femu_i128_checked_sub(a->u.time_ns, b->u.time_ns, &diff)) return make_soft_err();
        femu_cel_val_t dv = *a;
        dv.u.time_ns = diff;
        return dv;
      }
      return make_soft_err();
    }
    case CEL_BOP_MUL: {
      if ((a->kind == FEMU_CEL_VAL_INT || a->kind == FEMU_CEL_VAL_FLOAT) &&
          (b->kind == FEMU_CEL_VAL_INT || b->kind == FEMU_CEL_VAL_FLOAT)) {
        double da = a->kind == FEMU_CEL_VAL_INT ? (double)a->u.int_v : a->u.float_v;
        double db = b->kind == FEMU_CEL_VAL_INT ? (double)b->u.int_v : b->u.float_v;
        return make_float_val(da * db);
      }
      return make_soft_err();
    }
    case CEL_BOP_DIV: {
      if (a->kind == FEMU_CEL_VAL_INT && b->kind == FEMU_CEL_VAL_INT) {
        if (!femu_cel_i64_div_safe(a->u.int_v, b->u.int_v)) return make_soft_err();
        return make_int_val(a->u.int_v / b->u.int_v);
      }
      if ((a->kind == FEMU_CEL_VAL_INT || a->kind == FEMU_CEL_VAL_FLOAT) &&
          (b->kind == FEMU_CEL_VAL_INT || b->kind == FEMU_CEL_VAL_FLOAT)) {
        double da = a->kind == FEMU_CEL_VAL_INT ? (double)a->u.int_v : a->u.float_v;
        double db = b->kind == FEMU_CEL_VAL_INT ? (double)b->u.int_v : b->u.float_v;
        /* IEEE 754: `1.0 / 0.0` is infinity, not an error (`eval.rs:5014`, `arithmetic-013`) */
        return make_float_val(da / db);
      }
      return make_soft_err();
    }
    case CEL_BOP_MOD: {
      if (a->kind == FEMU_CEL_VAL_INT && b->kind == FEMU_CEL_VAL_INT) {
        /* `checked_rem`: a zero divisor and `i64::MIN % -1` both raise (`eval.rs:5000`) */
        if (!femu_cel_i64_div_safe(a->u.int_v, b->u.int_v)) return make_soft_err();
        return make_int_val(a->u.int_v % b->u.int_v);
      }
      if ((a->kind == FEMU_CEL_VAL_INT || a->kind == FEMU_CEL_VAL_FLOAT) &&
          (b->kind == FEMU_CEL_VAL_INT || b->kind == FEMU_CEL_VAL_FLOAT)) {
        double da = a->kind == FEMU_CEL_VAL_INT ? (double)a->u.int_v : a->u.float_v;
        double db = b->kind == FEMU_CEL_VAL_INT ? (double)b->u.int_v : b->u.float_v;
        return make_float_val(fmod(da, db)); /* NaN for a zero divisor, as Rust's `%` */
      }
      return make_soft_err();
    }
    default:
      return make_soft_err();
  }
}

bool femu_cel_coverage_init(femu_cel_coverage_t *c, const femu_cel_ruleset_t *rs) {
  c->positions = rs->program->positions;
  c->size = rs->program->expression_count;
  if (!c->size || c->counts) return true;
  if (!femu_arena_init_bounded(&c->arena, 4096U, 16U * 1024U * 1024U)) return false;
  c->counts = femu_arena_calloc(&c->arena, c->size, sizeof(*c->counts));
  if (!c->counts) femu_arena_destroy(&c->arena);
  return c->counts != NULL;
}

void femu_cel_coverage_reset(femu_cel_coverage_t *c) {
  const femu_cel_position_t *positions = c->positions;
  uint32_t size = c->size;
  femu_slice_t source = c->storage_source;
  bool tracing = c->tracing;
  uint64_t sequence = c->sequence;
  femu_cel_coverage_destroy(c);
  c->positions = positions;
  c->size = size;
  c->storage_source = source;
  c->tracing = tracing;
  c->sequence = sequence;
}

void femu_cel_coverage_destroy(femu_cel_coverage_t *c) {
  for (unsigned i = 0; i < FEMU_CEL_TRACE_CAPACITY; i++) free(c->traces[i].json);
  if (c->counts) femu_arena_destroy(&c->arena);
  memset(c, 0, sizeof(*c));
}

static bool same_observation(femu_cel_val_t a, femu_cel_val_t b) {
  if (a.kind != b.kind) return false;
  switch (a.kind) {
    case FEMU_CEL_VAL_BOOL: return a.u.bool_v == b.u.bool_v;
    case FEMU_CEL_VAL_STRING: return femu_slice_eq(a.u.slice_v, b.u.slice_v);
    case FEMU_CEL_VAL_INT: return a.u.int_v == b.u.int_v;
    case FEMU_CEL_VAL_FLOAT: return a.u.float_v == b.u.float_v;
    default: return true;
  }
}

/* Only scalar values and type tags survive the evaluation arena. Collection failure cannot change a decision. */
static void observe(femu_cel_coverage_t *c, uint32_t id, femu_cel_val_t value) {
  if (!c->counts || id >= c->size) return;
  if (value.kind == FEMU_CEL_VAL_SOFT_ERR || value.kind == FEMU_CEL_VAL_HARD_ERR) {
    if (!c->cause) c->cause = &c->positions[id];
  } else {
    c->cause = NULL;
    c->member = (femu_slice_t){0};
    c->null_member = false;
  }
  femu_cel_counts_t *node = &c->counts[id];
  if (!node->values && !node->omitted) c->expressions++;
  if (node->last_request != c->serial) {
    node->last_request = c->serial;
    node->request_omitted = 0;
  }
  c->observations = femu_cel_count_hit(c->observations);
  bool truncated = value.kind == FEMU_CEL_VAL_STRING && value.u.slice_v.len > 1024U;
  if (truncated) {
    size_t n = 1024U;
    while (n && (value.u.slice_v.ptr[n] & 0xc0U) == 0x80U) n--;
    value.u.slice_v.len = n;
  }
  unsigned n = 0;
  femu_cel_observation_t **slot = &node->values;
  while (*slot && ((*slot)->truncated != truncated || (*slot)->cause != c->cause ||
                   (*slot)->null_member != c->null_member || !same_observation((*slot)->value, value))) {
    slot = &(*slot)->next;
    n++;
  }
  if (!*slot) {
    if (n >= FEMU_CEL_VALUE_LIMIT) goto omitted;
    size_t len = value.kind == FEMU_CEL_VAL_STRING ? value.u.slice_v.len : 0U;
    femu_cel_observation_t *v = femu_arena_calloc(&c->arena, 1, sizeof(*v) + len);
    if (!v) goto omitted;
    v->value.kind = value.kind;
    if (value.kind == FEMU_CEL_VAL_STRING) {
      if (len) memcpy(v + 1, value.u.slice_v.ptr, len);
      v->value.u.slice_v = femu_slice_from_bytes((const uint8_t *)(v + 1), len);
    } else if (value.kind <= FEMU_CEL_VAL_FLOAT) v->value = value;
    v->truncated = truncated;
    v->cause = c->cause;
    v->member = c->member;
    v->null_member = c->null_member;
    *slot = v;
    c->bytes += sizeof(*v) + len;
    c->distinct++;
  }
  femu_cel_observation_t *v = *slot;
  if (v->last_request != c->serial) {
    v->last_request = c->serial;
    v->request_count = 0;
  }
  v->request_count = femu_cel_count_hit(v->request_count);
  v->count = femu_cel_count_hit(v->count);
  return;
omitted:
  node->omitted = femu_cel_count_hit(node->omitted);
  node->request_omitted = femu_cel_count_hit(node->request_omitted);
}

static femu_cel_val_t run_vm_at(cel_vm_t *vm, uint32_t entry_pc) {
  vm->vsp = 0U;
  vm->csp = 0U;
  vm->user_call_depth = 0U;
  uint32_t pc = entry_pc;

  while (pc < vm->rs->code_count) {
    const cel_bc_inst_t *in = &vm->rs->code[pc++];
    switch ((cel_bc_op_t)in->op) {
      case BC_OBSERVE:
        if (!vm->vsp) return make_hard_err();
        if (vm->req->coverage) observe(vm->req->coverage, in->a, vm->vstack[vm->vsp - 1U]);
        if (in->b && vm->vstack[vm->vsp - 1U].kind == FEMU_CEL_VAL_SOFT_ERR) pc = in->b;
        break;
      case BC_CHARGE: {
        uint32_t next_used = 0U;
        if (!femu_cel_budget_charge(vm->expr_used, in->a, vm->expr_max, &next_used)) {
          vm->expr_used = vm->expr_max;
          return make_hard_err();
        }
        vm->expr_used = next_used;
        break;
      }
      case BC_PUSH_NULL: {
        if (!femu_cel_stack_can_push(vm->vsp, 1U, CEL_VM_MAX_VAL_STACK)) return make_hard_err();
        femu_cel_val_t v;
        memset(&v, 0, sizeof(v));
        v.kind = FEMU_CEL_VAL_NULL;
        vm->vstack[vm->vsp++] = v;
        break;
      }
      case BC_PUSH_BOOL:
        if (!femu_cel_stack_can_push(vm->vsp, 1U, CEL_VM_MAX_VAL_STACK)) return make_hard_err();
        vm->vstack[vm->vsp++] = make_bool_val(in->subop != 0U);
        break;
      case BC_PUSH_INT:
        if (!femu_cel_stack_can_push(vm->vsp, 1U, CEL_VM_MAX_VAL_STACK)) return make_hard_err();
        vm->vstack[vm->vsp++] = make_int_val(vm->rs->consts[in->a].u.i64);
        break;
      case BC_PUSH_FLOAT:
        if (!femu_cel_stack_can_push(vm->vsp, 1U, CEL_VM_MAX_VAL_STACK)) return make_hard_err();
        vm->vstack[vm->vsp++] = make_float_val(vm->rs->consts[in->a].u.f64);
        break;
      case BC_PUSH_STR: {
        if (!femu_cel_stack_can_push(vm->vsp, 1U, CEL_VM_MAX_VAL_STACK)) return make_hard_err();
        const cel_const_t *text = &vm->rs->consts[in->a];
        vm->vstack[vm->vsp++] = make_str_val(femu_slice_from_bytes(text->u.ptr, text->len));
        break;
      }

      case BC_LOAD_VAR: {
        if (!femu_cel_stack_can_push(vm->vsp, 1U, CEL_VM_MAX_VAL_STACK)) return make_hard_err();
        const cel_const_t *text = &vm->rs->consts[in->a];
        femu_slice_t name = femu_slice_from_bytes(text->u.ptr, text->len);
        bool found = false;

        /* 1. Active user function frame (`lets` up to `visible_lets`, then `params`, then match binds) */
        if (vm->csp > 0U) {
          uint32_t fidx = vm->csp - 1U;
          uint32_t vis_lets = vm->cstack[fidx].let_count;
          if (vm->cstack[fidx].is_let_thunk) {
            vis_lets = vm->cstack[fidx].visible_lets;
            fidx = vm->cstack[fidx].target_frame_idx;
          }
          cel_vm_frame_t *fr = &vm->cstack[fidx];
          for (uint32_t l = vis_lets; l > 0U; l--) {
            cel_let_slot_t *ls = &fr->lets[l - 1U];
            if (femu_slice_eq(ls->name, name)) {
              if (ls->state == LET_STATE_RESOLVED) {
                if (ls->val.kind == FEMU_CEL_VAL_HARD_ERR) return make_hard_err();
                vm->vstack[vm->vsp++] = ls->val;
                found = true;
                break;
              }
              if (ls->state == LET_STATE_EVALUATING) {
                vm->vstack[vm->vsp++] = make_soft_err();
                found = true;
                break;
              }
              /* Lazy thunk invocation */
              if (vm->csp >= CEL_VM_MAX_CALL_STACK) return make_hard_err();
              ls->state = LET_STATE_EVALUATING;
              cel_vm_frame_t *th = &vm->cstack[vm->csp++];
              memset(th, 0, sizeof(*th));
              th->is_let_thunk = true;
              th->return_pc = pc;
              th->target_frame_idx = fidx;
              th->target_let_idx = l - 1U;
              th->visible_lets = ls->visible_lets;
              th->cap_bind_count = fr->cap_bind_count;
              pc = ls->entry_pc;
              found = true;
              break;
            }
          }
          if (found) break;

          for (uint32_t pi = fr->param_count; pi > 0U; pi--) {
            if (femu_slice_eq(fr->param_names[pi - 1U], name)) {
              vm->vstack[vm->vsp++] = fr->param_vals[pi - 1U];
              found = true;
              break;
            }
          }
          if (found) break;
        }

        /* 2. Enclosing match path capture bindings (`{docId}`, `database`, `bucket`, etc.) */
        uint32_t max_binds = vm->csp > 0U ? vm->cstack[vm->csp - 1U].cap_bind_count
                                          : vm->match_bind_count;
        for (uint32_t bi = max_binds; bi > 0U; bi--) {
          if (femu_slice_eq(vm->match_binds[bi - 1U].name, name)) {
            vm->vstack[vm->vsp++] = vm->match_binds[bi - 1U].val;
            found = true;
            break;
          }
        }
        if (found) break;

        /* 3. Built-in globals & namespaces (`request`, `resource`, `math`, `hashing`, ...) */
        if (femu_slice_eq(name, femu_slice_from_cstr("request"))) {
          vm->vstack[vm->vsp++] = vm->req_map;
        } else if (femu_slice_eq(name, femu_slice_from_cstr("resource"))) {
          if (!vm->req->has_existing_resource) {
            vm->absent_resource_used = true;
          }
          vm->vstack[vm->vsp++] = vm->res_val;
        } else if (femu_slice_eq(name, femu_slice_from_cstr("math"))) {
          femu_cel_val_t nv = {.kind = FEMU_CEL_VAL_NAMESPACE};
          nv.u.ns_id = CEL_NS_MATH;
          vm->vstack[vm->vsp++] = nv;
        } else if (femu_slice_eq(name, femu_slice_from_cstr("hashing"))) {
          femu_cel_val_t nv = {.kind = FEMU_CEL_VAL_NAMESPACE};
          nv.u.ns_id = CEL_NS_HASHING;
          vm->vstack[vm->vsp++] = nv;
        } else if (femu_slice_eq(name, femu_slice_from_cstr("duration"))) {
          femu_cel_val_t nv = {.kind = FEMU_CEL_VAL_NAMESPACE};
          nv.u.ns_id = CEL_NS_DURATION;
          vm->vstack[vm->vsp++] = nv;
        } else if (femu_slice_eq(name, femu_slice_from_cstr("timestamp"))) {
          femu_cel_val_t nv = {.kind = FEMU_CEL_VAL_NAMESPACE};
          nv.u.ns_id = CEL_NS_TIMESTAMP;
          vm->vstack[vm->vsp++] = nv;
        } else if (femu_slice_eq(name, femu_slice_from_cstr("latlng"))) {
          femu_cel_val_t nv = {.kind = FEMU_CEL_VAL_NAMESPACE};
          nv.u.ns_id = CEL_NS_LATLNG;
          vm->vstack[vm->vsp++] = nv;
        } else if (femu_slice_eq(name, femu_slice_from_cstr("firestore")) &&
                   vm->req->service == FEMU_CEL_SERVICE_STORAGE) {
          femu_cel_val_t nv = {.kind = FEMU_CEL_VAL_NAMESPACE};
          nv.u.ns_id = CEL_NS_FIRESTORE;
          vm->vstack[vm->vsp++] = nv;
        } else {
          vm->vstack[vm->vsp++] = make_soft_err();
        }
        break;
      }

      case BC_MEMBER: {
        if (vm->vsp < 1U) return make_hard_err();
        femu_cel_val_t obj = vm->vstack[vm->vsp - 1U];
        if (obj.kind == FEMU_CEL_VAL_HARD_ERR) return make_hard_err();
        const cel_const_t *text = &vm->rs->consts[in->a];
        femu_slice_t mname = femu_slice_from_bytes(text->u.ptr, text->len);
        const femu_cel_val_t *found = cel_map_lookup(&obj, mname);
        if (!found && vm->req->coverage && !vm->req->coverage->cause &&
            (obj.kind == FEMU_CEL_VAL_MAP || obj.kind == FEMU_CEL_VAL_NULL)) {
          vm->req->coverage->member = mname;
          vm->req->coverage->null_member = obj.kind == FEMU_CEL_VAL_NULL;
        }
        vm->vstack[vm->vsp - 1U] = (found != NULL) ? *found : make_soft_err();
        break;
      }

      case BC_INDEX: {
        if (vm->vsp < 2U) return make_hard_err();
        femu_cel_val_t idx = vm->vstack[--vm->vsp];
        femu_cel_val_t obj = vm->vstack[vm->vsp - 1U];
        if (obj.kind == FEMU_CEL_VAL_HARD_ERR || idx.kind == FEMU_CEL_VAL_HARD_ERR) {
          return make_hard_err();
        }
        if (obj.kind == FEMU_CEL_VAL_SOFT_ERR || idx.kind == FEMU_CEL_VAL_SOFT_ERR) {
          vm->vstack[vm->vsp - 1U] = make_soft_err();
          break;
        }
        femu_cel_val_t out = make_soft_err();
        if (idx.kind == FEMU_CEL_VAL_STRING && !cel_text_has_lone_unit(idx.u.slice_v.ptr, idx.u.slice_v.len)) {
          /* NULL when `obj` is not a map. */
          const femu_cel_val_t *found = cel_map_lookup(&obj, idx.u.slice_v);
          if (found != NULL) out = *found;
        } else if (obj.kind == FEMU_CEL_VAL_LIST && idx.kind == FEMU_CEL_VAL_INT) {
          if (idx.u.int_v >= 0LL && (uint64_t)idx.u.int_v < (uint64_t)obj.u.list_v.count) {
            out = obj.u.list_v.items[(size_t)idx.u.int_v];
          }
        } else if (obj.kind == FEMU_CEL_VAL_STRING && idx.kind == FEMU_CEL_VAL_INT) {
          out = cel_utf16_slice_op(obj.u.slice_v, idx.u.int_v, 0LL, true,
                                   vm->rs->lone_surrogates_production, vm->arena);
          if (out.kind == FEMU_CEL_VAL_HARD_ERR) return make_hard_err();
        } else if (obj.kind == FEMU_CEL_VAL_PATH && idx.kind == FEMU_CEL_VAL_INT) {
          if (idx.u.int_v >= 0LL && (uint64_t)idx.u.int_v < (uint64_t)obj.u.path_v.count) {
            out = make_str_val(obj.u.path_v.segs[(size_t)idx.u.int_v]);
          }
        }
        vm->vstack[vm->vsp - 1U] = out;
        break;
      }

      case BC_SLICE: {
        if (vm->vsp < 3U) return make_hard_err();
        femu_cel_val_t hi = vm->vstack[--vm->vsp];
        femu_cel_val_t lo = vm->vstack[--vm->vsp];
        femu_cel_val_t obj = vm->vstack[vm->vsp - 1U];
        if (obj.kind == FEMU_CEL_VAL_HARD_ERR || lo.kind == FEMU_CEL_VAL_HARD_ERR ||
            hi.kind == FEMU_CEL_VAL_HARD_ERR) {
          return make_hard_err();
        }
        if (lo.kind != FEMU_CEL_VAL_INT || hi.kind != FEMU_CEL_VAL_INT) {
          vm->vstack[vm->vsp - 1U] = make_soft_err();
          break;
        }
        femu_cel_val_t out = make_soft_err();
        if (obj.kind == FEMU_CEL_VAL_STRING) {
          out = cel_utf16_slice_op(obj.u.slice_v, lo.u.int_v, hi.u.int_v, false,
                                   vm->rs->lone_surrogates_production, vm->arena);
          if (out.kind == FEMU_CEL_VAL_HARD_ERR) return make_hard_err();
        } else if (obj.kind == FEMU_CEL_VAL_LIST) {
          int64_t l64 = lo.u.int_v;
          int64_t h64 = hi.u.int_v;
          if (l64 >= 0LL && h64 >= 0LL &&
              (uint64_t)l64 <= UINT32_MAX && (uint64_t)h64 <= UINT32_MAX &&
              FemuCelSpec_cel_valid_utf16_slice(
                  (uint32_t)obj.u.list_v.count, (uint32_t)l64, (uint32_t)h64)) {
            out.kind = FEMU_CEL_VAL_LIST;
            out.u.list_v.items = obj.u.list_v.items + (size_t)l64;
            out.u.list_v.count = (size_t)(h64 - l64);
          }
        }
        vm->vstack[vm->vsp - 1U] = out;
        break;
      }

      case BC_UNARY_NOT: {
        if (vm->vsp < 1U) return make_hard_err();
        uint8_t k4 = val_to_kleene4(&vm->vstack[vm->vsp - 1U]);
        uint8_t r4 = FemuCelSpec_cel_not4(k4);
        if (r4 == 3U) return make_hard_err();
        vm->vstack[vm->vsp - 1U] = kleene4_to_val(r4);
        break;
      }

      case BC_UNARY_NEG: {
        if (vm->vsp < 1U) return make_hard_err();
        femu_cel_val_t v = vm->vstack[vm->vsp - 1U];
        if (v.kind == FEMU_CEL_VAL_HARD_ERR) return make_hard_err();
        if (v.kind == FEMU_CEL_VAL_INT) {
          vm->vstack[vm->vsp - 1U] = femu_cel_i64_neg_safe(v.u.int_v)
                                         ? make_int_val(-v.u.int_v)
                                         : make_soft_err();
        } else if (v.kind == FEMU_CEL_VAL_FLOAT) {
          vm->vstack[vm->vsp - 1U] = make_float_val(-v.u.float_v);
        } else {
          vm->vstack[vm->vsp - 1U] = make_soft_err();
        }
        break;
      }

      case BC_OR_STEP: {
        if (vm->vsp < 1U) return make_hard_err();
        uint8_t l4 = val_to_kleene4(&vm->vstack[vm->vsp - 1U]);
        if (l4 == 3U) return make_hard_err();
        if (l4 == 1U) {
          /* `true || B` short-circuits `B` */
          vm->vstack[vm->vsp - 1U] = make_bool_val(true);
          pc = in->a;
        }
        break;
      }
      case BC_OR_JOIN: {
        if (vm->vsp < 2U) return make_hard_err();
        uint8_t r4 = val_to_kleene4(&vm->vstack[--vm->vsp]);
        uint8_t l4 = val_to_kleene4(&vm->vstack[vm->vsp - 1U]);
        uint8_t j4 = FemuCelSpec_cel_or4(l4, r4);
        if (j4 == 3U) return make_hard_err();
        vm->vstack[vm->vsp - 1U] = kleene4_to_val(j4);
        break;
      }
      case BC_AND_STEP: {
        if (vm->vsp < 1U) return make_hard_err();
        uint8_t l4 = val_to_kleene4(&vm->vstack[vm->vsp - 1U]);
        if (l4 == 3U) return make_hard_err();
        if (l4 == 0U) {
          /* `false && B` short-circuits `B` */
          vm->vstack[vm->vsp - 1U] = make_bool_val(false);
          pc = in->a;
        }
        break;
      }
      case BC_AND_JOIN: {
        if (vm->vsp < 2U) return make_hard_err();
        uint8_t r4 = val_to_kleene4(&vm->vstack[--vm->vsp]);
        uint8_t l4 = val_to_kleene4(&vm->vstack[vm->vsp - 1U]);
        uint8_t j4 = FemuCelSpec_cel_and4(l4, r4);
        if (j4 == 3U) return make_hard_err();
        vm->vstack[vm->vsp - 1U] = kleene4_to_val(j4);
        break;
      }

      case BC_TERNARY_COND: {
        if (vm->vsp < 1U) return make_hard_err();
        femu_cel_val_t cv = vm->vstack[--vm->vsp];
        if (cv.kind == FEMU_CEL_VAL_HARD_ERR) return make_hard_err();
        if (cv.kind == FEMU_CEL_VAL_BOOL) {
          if (!cv.u.bool_v) pc = in->a; /* jump to `else_pc` */
        } else {
          /* Non-boolean or SoftErr condition is strict: push SoftErr & jump `end_pc` */
          if (!femu_cel_stack_can_push(vm->vsp, 1U, CEL_VM_MAX_VAL_STACK)) return make_hard_err();
          vm->vstack[vm->vsp++] = make_soft_err();
          pc = in->b;
        }
        break;
      }

      case BC_JUMP:
        pc = in->a;
        break;

      case BC_BINOP: {
        if (vm->vsp < 2U) return make_hard_err();
        femu_cel_val_t rhs = vm->vstack[--vm->vsp];
        femu_cel_val_t lhs = vm->vstack[vm->vsp - 1U];
        femu_cel_val_t out = eval_binop_values(vm, (cel_binop_t)in->subop, &lhs, &rhs);
        if (out.kind == FEMU_CEL_VAL_HARD_ERR) return make_hard_err();
        vm->vstack[vm->vsp - 1U] = out;
        break;
      }

      case BC_IS_TYPE: {
        if (vm->vsp < 1U) return make_hard_err();
        femu_cel_val_t v = vm->vstack[vm->vsp - 1U];
        if (v.kind == FEMU_CEL_VAL_HARD_ERR) return make_hard_err();
        if (v.kind == FEMU_CEL_VAL_SOFT_ERR) {
          vm->vstack[vm->vsp - 1U] = make_soft_err();
          break;
        }
        if (femu_cel_abstract_kind((uint32_t)v.kind)) {
          vm->vstack[vm->vsp - 1U] = cel_abstract_is(&v, (cel_is_type_t)in->subop);
          break;
        }
        /* Note: `Set` returns `false` on ALL `is <type>` checks (`eval.rs:6492`)! */
        bool ok = false;
        switch ((cel_is_type_t)in->subop) {
          case CEL_IS_BOOL:      ok = (v.kind == FEMU_CEL_VAL_BOOL); break;
          case CEL_IS_BYTES:     ok = (v.kind == FEMU_CEL_VAL_BYTES); break;
          case CEL_IS_DURATION:  ok = (v.kind == FEMU_CEL_VAL_DURATION); break;
          case CEL_IS_FLOAT:     ok = (v.kind == FEMU_CEL_VAL_FLOAT); break;
          case CEL_IS_INT:       ok = (v.kind == FEMU_CEL_VAL_INT); break;
          case CEL_IS_LATLNG:    ok = (v.kind == FEMU_CEL_VAL_LATLNG); break;
          case CEL_IS_LIST:      ok = (v.kind == FEMU_CEL_VAL_LIST); break;
          case CEL_IS_MAP:       ok = (v.kind == FEMU_CEL_VAL_MAP); break;
          case CEL_IS_NUMBER:    ok = (v.kind == FEMU_CEL_VAL_INT || v.kind == FEMU_CEL_VAL_FLOAT); break;
          case CEL_IS_PATH:      ok = (v.kind == FEMU_CEL_VAL_PATH); break;
          case CEL_IS_SET:       ok = false; break;
          case CEL_IS_STRING:    ok = (v.kind == FEMU_CEL_VAL_STRING || v.kind == FEMU_CEL_VAL_FRAGMENT); break;
          case CEL_IS_TIMESTAMP: ok = (v.kind == FEMU_CEL_VAL_TIMESTAMP); break;
        }
        vm->vstack[vm->vsp - 1U] = make_bool_val(ok);
        break;
      }

      case BC_MAKE_LIST: {
        uint16_t cnt = in->argc;
        if (vm->vsp < cnt) return make_hard_err();
        femu_cel_val_t *base = &vm->vstack[vm->vsp - cnt];
        bool soft = false;
        for (uint16_t i = 0U; i < cnt; i++) {
          if (base[i].kind == FEMU_CEL_VAL_HARD_ERR) return make_hard_err();
          if (femu_cel_abstract_kind((uint32_t)base[i].kind)) soft = true;
        }
        vm->vsp -= cnt;
        if (soft) {
          vm->vstack[vm->vsp++] = make_soft_err();
          break;
        }
        femu_cel_val_t *arr = NULL;
        if (cnt > 0U) {
          arr = (femu_cel_val_t *)femu_arena_alloc(vm->arena, cnt * sizeof(femu_cel_val_t));
          if (arr == NULL) return make_hard_err();
          memcpy(arr, base, cnt * sizeof(femu_cel_val_t));
        }
        femu_cel_val_t lv;
        memset(&lv, 0, sizeof(lv));
        lv.kind = FEMU_CEL_VAL_LIST;
        lv.u.list_v.items = arr;
        lv.u.list_v.count = cnt;
        vm->vstack[vm->vsp++] = lv;
        break;
      }

      case BC_MAKE_MAP: {
        uint32_t pair_slots = (uint32_t)in->argc * 2U;
        if (vm->vsp < pair_slots) return make_hard_err();
        femu_cel_val_t *base = &vm->vstack[vm->vsp - pair_slots];
        bool soft = false;
        for (uint32_t i = 0U; i < pair_slots; i++) {
          if (base[i].kind == FEMU_CEL_VAL_HARD_ERR) return make_hard_err();
          if (femu_cel_abstract_kind((uint32_t)base[i].kind)) soft = true;
        }
        vm->vsp -= pair_slots;
        if (soft) {
          vm->vstack[vm->vsp++] = make_soft_err();
          break;
        }
        femu_cel_kv_t *entries = NULL;
        size_t ucnt = 0U;
        if (in->argc > 0U) {
          entries = (femu_cel_kv_t *)femu_arena_alloc(vm->arena, in->argc * sizeof(femu_cel_kv_t));
          femu_cel_val_t *vpool = (femu_cel_val_t *)femu_arena_alloc(vm->arena, in->argc * sizeof(femu_cel_val_t));
          if (entries == NULL || vpool == NULL) return make_hard_err();
          for (uint16_t i = 0U; i < in->argc; i++) {
            femu_slice_t k = base[i * 2U].u.slice_v;
            vpool[i] = base[i * 2U + 1U];
            bool overwritten = false;
            for (size_t j = 0U; j < ucnt; j++) {
              if (femu_slice_eq(entries[j].key, k)) {
                entries[j].val = &vpool[i];
                overwritten = true;
                break;
              }
            }
            if (!overwritten) {
              entries[ucnt].key = k;
              entries[ucnt].val = &vpool[i];
              ucnt++;
            }
          }
        }
        femu_cel_val_t mv;
        memset(&mv, 0, sizeof(mv));
        mv.kind = FEMU_CEL_VAL_MAP;
        mv.u.map_v.entries = entries;
        mv.u.map_v.count = ucnt;
        vm->vstack[vm->vsp++] = mv;
        break;
      }

      case BC_MAKE_PATH: {
        uint16_t cnt = in->argc;
        if (vm->vsp < cnt) return make_hard_err();
        femu_cel_val_t *base = &vm->vstack[vm->vsp - cnt];
        femu_slice_t flat_segs[FEMU_CEL_MAX_PATH_SEGS];
        size_t fcnt = 0U;
        bool soft = false;
        for (uint16_t i = 0U; i < cnt; i++) {
          if (base[i].kind == FEMU_CEL_VAL_HARD_ERR) return make_hard_err();
          if (base[i].kind == FEMU_CEL_VAL_SOFT_ERR) { soft = true; continue; }
          if (base[i].kind == FEMU_CEL_VAL_PATH) {
            for (size_t k = 0U; k < base[i].u.path_v.count; k++) {
              if (fcnt >= FEMU_CEL_MAX_PATH_SEGS) { soft = true; break; }
              flat_segs[fcnt++] = base[i].u.path_v.segs[k];
            }
          } else {
            femu_cel_val_t sv = eval_global_builtin(vm, femu_slice_from_cstr("string"), &base[i], 1U);
            if (sv.kind == FEMU_CEL_VAL_HARD_ERR) return make_hard_err();
            if (sv.kind != FEMU_CEL_VAL_STRING || fcnt >= FEMU_CEL_MAX_PATH_SEGS) {
              soft = true;
              continue;
            }
            /* A string binding contributes exactly one segment, even when empty. */
            flat_segs[fcnt++] = sv.u.slice_v;
          }
        }
        vm->vsp -= cnt;
        if (soft) {
          vm->vstack[vm->vsp++] = make_soft_err();
          break;
        }
        femu_slice_t *arr = NULL;
        if (fcnt > 0U) {
          arr = (femu_slice_t *)femu_arena_alloc(vm->arena, fcnt * sizeof(femu_slice_t));
          if (arr == NULL) return make_hard_err();
          memcpy(arr, flat_segs, fcnt * sizeof(femu_slice_t));
        }
        femu_cel_val_t pv;
        memset(&pv, 0, sizeof(pv));
        pv.kind = FEMU_CEL_VAL_PATH;
        pv.u.path_v.segs = arr;
        pv.u.path_v.count = fcnt;
        vm->vstack[vm->vsp++] = pv;
        break;
      }

      case BC_CALL_USER: {
        uint16_t argc = in->argc;
        if (vm->vsp < argc) return make_hard_err();
        femu_cel_val_t *args = &vm->vstack[vm->vsp - argc];
        /* Soft errors travel with the binding, just as they do for a let. */
        for (uint16_t i = 0U; i < argc; i++) {
          if (args[i].kind == FEMU_CEL_VAL_HARD_ERR) return make_hard_err();
        }
        const cel_fn_compiled_t *fn = &vm->rs->fns[in->a];
        if (argc != fn->param_count) {
          vm->vsp -= argc;
          vm->vstack[vm->vsp++] = make_soft_err();
          break;
        }
        /* 20 calls between functions are 21 frames (`eval.rs:321`) */
        if (vm->user_call_depth + 1U > FEMU_CEL_MAX_CALL_DEPTH + 1U ||
            vm->csp >= CEL_VM_MAX_CALL_STACK) {
          return make_hard_err();
        }
        cel_vm_frame_t *fr = &vm->cstack[vm->csp++];
        memset(fr, 0, sizeof(*fr));
        fr->is_let_thunk = false;
        fr->fn_id = in->a;
        fr->return_pc = pc;
        fr->param_count = argc;
        for (uint16_t i = 0U; i < argc; i++) {
          fr->param_names[i] = fn->params[i];
          fr->param_vals[i] = args[i];
        }
        vm->vsp -= argc;
        fr->let_count = fn->let_count;
        for (uint32_t l = 0U; l < fn->let_count; l++) {
          fr->lets[l].name = fn->lets[l].name;
          fr->lets[l].state = LET_STATE_LAZY;
          fr->lets[l].entry_pc = fn->lets[l].entry_pc;
          fr->lets[l].visible_lets = l;
        }
        uint32_t lex_caps = (fn->scope_id < vm->rs->scope_count) ? vm->rs->scopes[fn->scope_id].cap_bind_count : 0U;
        fr->cap_bind_count = lex_caps < vm->match_bind_count ? lex_caps : vm->match_bind_count;
        vm->user_call_depth++;
        if (vm->max_call_depth < vm->user_call_depth) vm->max_call_depth = vm->user_call_depth;
        pc = fn->body_pc;
        break;
      }

      case BC_CALL_GLOBAL: {
        uint16_t argc = in->argc;
        if (vm->vsp < argc) return make_hard_err();
        femu_cel_val_t *args = &vm->vstack[vm->vsp - argc];
        bool soft = false;
        for (uint16_t i = 0U; i < argc; i++) {
          if (args[i].kind == FEMU_CEL_VAL_HARD_ERR) return make_hard_err();
          if (args[i].kind == FEMU_CEL_VAL_SOFT_ERR) soft = true;
        }
        vm->vsp -= argc;
        if (soft) {
          vm->vstack[vm->vsp++] = make_soft_err();
          break;
        }
        const cel_const_t *text = &vm->rs->consts[in->a];
        femu_cel_val_t out = eval_global_builtin(vm, femu_slice_from_bytes(text->u.ptr, text->len), args, argc);
        if (out.kind == FEMU_CEL_VAL_HARD_ERR) return make_hard_err();
        vm->vstack[vm->vsp++] = out;
        break;
      }

      case BC_CALL_METHOD: {
        uint16_t argc = in->argc;
        if (vm->vsp < (uint32_t)argc + 1U) return make_hard_err();
        femu_cel_val_t *recv = &vm->vstack[vm->vsp - (uint32_t)argc - 1U];
        femu_cel_val_t *args = &vm->vstack[vm->vsp - argc];
        if (recv->kind == FEMU_CEL_VAL_HARD_ERR) return make_hard_err();
        bool soft = (recv->kind == FEMU_CEL_VAL_SOFT_ERR);
        for (uint16_t i = 0U; i < argc; i++) {
          if (args[i].kind == FEMU_CEL_VAL_HARD_ERR) return make_hard_err();
          if (args[i].kind == FEMU_CEL_VAL_SOFT_ERR) soft = true;
        }
        femu_cel_val_t rcopy = *recv;
        vm->vsp -= ((uint32_t)argc + 1U);
        if (soft) {
          vm->vstack[vm->vsp++] = make_soft_err();
          break;
        }
        const cel_const_t *text = &vm->rs->consts[in->a];
        femu_cel_val_t out = eval_method_call(
            vm, &rcopy, femu_slice_from_bytes(text->u.ptr, text->len), args, argc, in->b);
        if (out.kind == FEMU_CEL_VAL_HARD_ERR) return make_hard_err();
        vm->vstack[vm->vsp++] = out;
        break;
      }

      case BC_RET: {
        if (vm->vsp < 1U) return make_hard_err();
        femu_cel_val_t rv = vm->vstack[--vm->vsp];
        if (rv.kind == FEMU_CEL_VAL_HARD_ERR) return make_hard_err();
        if (vm->csp == 0U) {
          return rv;
        }
        cel_vm_frame_t *fr = &vm->cstack[--vm->csp];
        if (fr->is_let_thunk) {
          cel_let_slot_t *ls = &vm->cstack[fr->target_frame_idx].lets[fr->target_let_idx];
          ls->state = LET_STATE_RESOLVED;
          ls->val = rv;
        } else {
          vm->user_call_depth--;
        }
        if (!femu_cel_stack_can_push(vm->vsp, 1U, CEL_VM_MAX_VAL_STACK)) return make_hard_err();
        vm->vstack[vm->vsp++] = rv;
        pc = fr->return_pc;
        break;
      }
    }
  }
  return make_soft_err();
}

/* --- `match` Path Tree Traversal & `allow` Aggregation --- */

static uint8_t eval_match_tree(cel_vm_t *vm,
                               const cel_match_block_t *mb,
                               size_t req_seg_idx,
                               uint8_t rules_version);

static uint8_t match_pattern_step(cel_vm_t *vm,
                                  const cel_match_block_t *mb,
                                  uint32_t pat_idx,
                                  size_t req_idx,
                                  uint32_t saved_bind_cnt,
                                  uint8_t rules_version) {
  if (pat_idx == mb->path_len) {
    uint8_t agg = 0U;
    if (req_idx == vm->req->path_seg_count) {
      /* Exact full path match: evaluate `allow` rules covering `req->method` */
      for (uint32_t a = 0U; a < mb->allow_count; a++) {
        if (!FemuCelSpec_cel_rule_covers_method(mb->allows[a].method_mask, (uint8_t)vm->req->method)) {
          continue;
        }
        if (mb->allows[a].unconditional) {
          agg = FemuCelSpec_cel_or4(agg, 1U);
          if (agg == 1U) return 1U;
        } else {
          vm->doc_budget_hit = false;
          femu_cel_coverage_t *coverage = vm->req->coverage;
          if (coverage) {
            coverage->cause = NULL;
            coverage->member = (femu_slice_t){0};
            coverage->null_member = false;
            uint32_t root = vm->rs->code[mb->allows[a].cond_pc].b;
            if (!coverage->evaluated_line && root < coverage->size)
              coverage->evaluated_line = coverage->positions[root].line;
          }
          vm->trace_get = (femu_slice_t){0};
          vm->trace_invalid = false;
          vm->trace_missing = false;
          femu_cel_val_t r = run_vm_at(vm, mb->allows[a].cond_pc);
          /* An abort returns before the condition's final observation instruction. */
          if (r.kind == FEMU_CEL_VAL_HARD_ERR && vm->req->coverage)
            observe(vm->req->coverage, vm->rs->code[mb->allows[a].cond_pc].b, r);
          uint8_t r4 = val_to_kleene4(&r);
          if (vm->req->service == FEMU_CEL_SERVICE_STORAGE) {
            const char *rules = getenv("FIREEMU_TRACE_RULES"), *storage = getenv("FIREEMU_TRACE_STORAGE");
            bool enabled = (rules && *rules && strcmp(rules, "0")) || (storage && *storage && strcmp(storage, "0"));
            uint8_t trace = femu_cel_storage_trace(enabled, vm->trace_missing, r4);
            if (trace) {
              const char *reason = vm->trace_invalid ? "firestore.get invalid path" :
                                   trace == 1U ? "firestore.get missing" : trace == 2U ? "condition false" : "condition error";
              femu_slice_t path = vm->trace_get;
              if (path.ptr && femu_cel_room(0, path.len, 2147483647U))
                femu_diagnostic_line("[storage rules] %s %.*s", reason, (int)path.len, (const char *)path.ptr);
              else
                femu_diagnostic_line("[storage rules] %s", reason);
            }
          }
          uint32_t outcome = femu_cel_allow_outcome(r4, vm->doc_budget_hit);
          if (outcome != 0U) {
            /* Reference `eval.rs` `walk_items` and `stops_request`: running out of the document-access budget is an
             * error the walk remembers while later allows are still heard; any other hard error ends the request. */
            if (outcome == 1U) return 3U;
            vm->doc_budget_hit = false;
            vm->doc_budget_raised = true;
            continue;
          }
          agg = FemuCelSpec_cel_or4(agg, r4);
          if (agg == 1U) return 1U;
        }
      }
    }
    /* Traverse nested `match` blocks (`req_idx <= path_seg_count`) */
    for (uint32_t c = 0U; c < mb->child_count; c++) {
      uint8_t sub = eval_match_tree(vm, &mb->children[c], req_idx, rules_version);
      if (sub == 3U) return 3U;
      agg = FemuCelSpec_cel_or4(agg, sub);
      if (agg == 1U) return 1U;
    }
    return agg;
  }

  const cel_path_seg_t *ps = &mb->path[pat_idx];
  if (ps->kind == CEL_PSEG_LITERAL) {
    if (req_idx < vm->req->path_seg_count) {
      femu_slice_t rseg = vm->req->path_segs[req_idx];
      bool is_abs = cel_req_seg_form(vm->req->abstract_path, vm->req->service == FEMU_CEL_SERVICE_STORAGE, req_idx,
                                     vm->req->path_seg_count, rseg.ptr, rseg.len, CEL_PATH_MARKERS) != 0U;
      if (!is_abs && femu_slice_eq(rseg, ps->text)) {
        return match_pattern_step(vm, mb, pat_idx + 1U, req_idx + 1U, saved_bind_cnt, rules_version);
      }
    }
    return 0U;
  }

  if (ps->kind == CEL_PSEG_CAPTURE) {
    if (req_idx < vm->req->path_seg_count && femu_cel_bind_room(vm->match_bind_count)) {
      femu_slice_t rseg = vm->req->path_segs[req_idx];
      uint8_t form = cel_req_seg_form(vm->req->abstract_path, vm->req->service == FEMU_CEL_SERVICE_STORAGE, req_idx,
                                      vm->req->path_seg_count, rseg.ptr, rseg.len, CEL_PATH_MARKERS);
      if (form == 2U) {
        return 0U; /* Multi-segment collection-group / Storage list prefix only matches `{rest=**}` (`eval.rs:90`) */
      }
      bool is_abs_seg = form == 1U;
      uint32_t slot = vm->match_bind_count++;
      vm->match_binds[slot].name = ps->text;
      vm->match_binds[slot].val = is_abs_seg ? make_soft_err() : make_str_val(rseg);
      uint8_t res = match_pattern_step(
          vm, mb, pat_idx + 1U, req_idx + 1U, saved_bind_cnt, rules_version);
      vm->match_bind_count = slot;
      return res;
    }
    return 0U;
  }

  if (ps->kind == CEL_PSEG_WILDCARD_REC) {
    /* `rules_version = '2'`: `{x=**}` matches `0+` segments; `'1'`: `1+` segments */
    uint64_t min_take = 0U;
    uint64_t max_take = 0U;
    if (req_idx > vm->req->path_seg_count ||
        !femu_cel_take_bounds(rules_version, req_idx, vm->req->path_seg_count, &min_take, &max_take)) return 0U;
    uint8_t agg = 0U;
    for (size_t take = (size_t)min_take; take <= max_take; take++) {
      if (!femu_cel_bind_room(vm->match_bind_count)) break;
      bool has_abs = false;
      if (vm->req->abstract_path) {
        for (size_t k = 0U; k < take; k++) {
          femu_slice_t s = vm->req->path_segs[req_idx + k];
          if (cel_req_seg_form(true, vm->req->service == FEMU_CEL_SERVICE_STORAGE, req_idx + k,
                               vm->req->path_seg_count, s.ptr, s.len, CEL_PATH_MARKERS) != 0U) {
            has_abs = true;
            break;
          }
        }
      }
      femu_cel_val_t pval;
      if (has_abs) {
        pval = make_soft_err();
      } else {
        memset(&pval, 0, sizeof(pval));
        pval.kind = FEMU_CEL_VAL_PATH;
        pval.u.path_v.segs = vm->req->path_segs + req_idx;
        pval.u.path_v.count = take;
      }
      uint32_t slot = vm->match_bind_count++;
      vm->match_binds[slot].name = ps->text;
      vm->match_binds[slot].val = pval;
      uint8_t sub = match_pattern_step(
          vm, mb, pat_idx + 1U, req_idx + take, saved_bind_cnt, rules_version);
      vm->match_bind_count = slot;
      if (sub == 3U) return 3U;
      agg = FemuCelSpec_cel_or4(agg, sub);
      if (agg == 1U) return 1U;
    }
    return agg;
  }
  return 0U;
}

static uint8_t eval_match_tree(cel_vm_t *vm,
                               const cel_match_block_t *mb,
                               size_t req_seg_idx,
                               uint8_t rules_version) {
  uint32_t saved = vm->match_bind_count;
  uint8_t res = match_pattern_step(vm, mb, 0U, req_seg_idx, saved, rules_version);
  vm->match_bind_count = saved;
  return res;
}

/* --- Public Value Conversion & Evaluation Entry Points --- */

bool femu_cel_val_from_firestore(const femu_value_t *fv,
                                 femu_arena_t *arena,
                                 femu_cel_val_t *out_val) {
  if (fv == NULL || arena == NULL || out_val == NULL) return false;
  memset(out_val, 0, sizeof(*out_val));
  switch (fv->kind) {
    case FEMU_VAL_NULL:
      out_val->kind = FEMU_CEL_VAL_NULL;
      return true;
    case FEMU_VAL_BOOL:
      out_val->kind = FEMU_CEL_VAL_BOOL;
      out_val->u.bool_v = fv->u.bool_val;
      return true;
    case FEMU_VAL_INT64:
      out_val->kind = FEMU_CEL_VAL_INT;
      out_val->u.int_v = fv->u.int64_val;
      return true;
    case FEMU_VAL_DOUBLE:
      out_val->kind = FEMU_CEL_VAL_FLOAT;
      out_val->u.float_v = fv->u.double_val;
      return true;
    case FEMU_VAL_TIMESTAMP:
      out_val->kind = FEMU_CEL_VAL_TIMESTAMP;
      out_val->u.time_ns =
          femu_i128_from_sec_nanos(fv->u.timestamp_val.seconds, fv->u.timestamp_val.nanos);
      return true;
    case FEMU_VAL_STRING:
      out_val->kind = FEMU_CEL_VAL_STRING;
      out_val->u.slice_v = fv->u.slice_val;
      return true;
    case FEMU_VAL_BYTES:
      out_val->kind = FEMU_CEL_VAL_BYTES;
      out_val->u.slice_v = fv->u.slice_val;
      return true;
    case FEMU_VAL_REFERENCE: {
      /* Firestore reference resource name `projects/{p}/databases/{db}/documents/...` -> `Path(["databases", db, "documents", ...])` */
      femu_doc_path_view_t view;
      if (femu_firestore_parse_document_path(fv->u.slice_val, &view) == FEMU_PATH_OK) {
        femu_slice_t segs[FEMU_CEL_MAX_PATH_SEGS];
        size_t cnt = 0U;
        segs[cnt++] = femu_slice_from_cstr("databases");
        segs[cnt++] = view.database_id;
        segs[cnt++] = femu_slice_from_cstr("documents");
        size_t p = 0U;
        while (p < view.relative_path.len) {
          if (cnt >= FEMU_CEL_MAX_PATH_SEGS) return false;
          size_t st = p;
          p = femu_cel_slash_end(view.relative_path.ptr, view.relative_path.len, p);
          segs[cnt++] = femu_slice_from_bytes(view.relative_path.ptr + st, p - st);
          if (p < view.relative_path.len && view.relative_path.ptr[p] == '/') p++;
        }
        femu_slice_t *arr = (femu_slice_t *)femu_arena_alloc(arena, cnt * sizeof(femu_slice_t));
        if (arr == NULL) return false;
        memcpy(arr, segs, cnt * sizeof(femu_slice_t));
        out_val->kind = FEMU_CEL_VAL_PATH;
        out_val->u.path_v.segs = arr;
        out_val->u.path_v.count = cnt;
        return true;
      }
      out_val->kind = FEMU_CEL_VAL_STRING;
      out_val->u.slice_v = fv->u.slice_val;
      return true;
    }
    case FEMU_VAL_GEOPOINT:
      out_val->kind = FEMU_CEL_VAL_LATLNG;
      out_val->u.latlng_v = fv->u.geopoint_val;
      return true;
    case FEMU_VAL_ARRAY: {
      size_t cnt = fv->u.array_val.count;
      femu_cel_val_t *items = NULL;
      if (cnt > 0U) {
        uint64_t bytes = femu_cel_array_bytes(cnt, sizeof(femu_cel_val_t), (uint64_t)SIZE_MAX);
        items = bytes == 0U ? NULL : (femu_cel_val_t *)femu_arena_alloc(arena, (size_t)bytes);
        if (items == NULL) return false;
        for (size_t i = 0U; i < cnt; i++) {
          if (!femu_cel_val_from_firestore(&fv->u.array_val.items[i], arena, &items[i])) {
            return false;
          }
        }
      }
      out_val->kind = FEMU_CEL_VAL_LIST;
      out_val->u.list_v.items = items;
      out_val->u.list_v.count = cnt;
      return true;
    }
    case FEMU_VAL_VECTOR: {
      /* Represent Vector as `{"__type__": "__vector__", "value": [dims...]}` map in Rules */
      size_t cnt = fv->u.vector_val.count;
      femu_cel_val_t *dims = NULL;
      if (cnt > 0U) {
        uint64_t bytes = femu_cel_array_bytes(cnt, sizeof(femu_cel_val_t), (uint64_t)SIZE_MAX);
        dims = bytes == 0U ? NULL : (femu_cel_val_t *)femu_arena_alloc(arena, (size_t)bytes);
        if (dims == NULL) return false;
        for (size_t i = 0U; i < cnt; i++) {
          dims[i] = make_float_val(fv->u.vector_val.dims[i]);
        }
      }
      femu_cel_kv_t *ents =
          (femu_cel_kv_t *)femu_arena_alloc(arena, 2U * sizeof(femu_cel_kv_t));
      femu_cel_val_t *vs =
          (femu_cel_val_t *)femu_arena_alloc(arena, 2U * sizeof(femu_cel_val_t));
      if (ents == NULL || vs == NULL) return false;
      vs[0] = make_str_val(femu_slice_from_cstr("__vector__"));
      memset(&vs[1], 0, sizeof(vs[1]));
      vs[1].kind = FEMU_CEL_VAL_LIST;
      vs[1].u.list_v.items = dims;
      vs[1].u.list_v.count = cnt;
      ents[0].key = femu_slice_from_cstr("__type__");
      ents[0].val = &vs[0];
      ents[1].key = femu_slice_from_cstr("value");
      ents[1].val = &vs[1];
      out_val->kind = FEMU_CEL_VAL_MAP;
      out_val->u.map_v.entries = ents;
      out_val->u.map_v.count = 2U;
      return true;
    }
    case FEMU_VAL_MAP: {
      size_t cnt = fv->u.map_val.count;
      femu_cel_kv_t *ents = NULL;
      if (cnt > 0U) {
        uint64_t entry_bytes = femu_cel_array_bytes(cnt, sizeof(femu_cel_kv_t), (uint64_t)SIZE_MAX);
        uint64_t value_bytes = femu_cel_array_bytes(cnt, sizeof(femu_cel_val_t), (uint64_t)SIZE_MAX);
        if (entry_bytes == 0U || value_bytes == 0U) return false;
        ents = (femu_cel_kv_t *)femu_arena_alloc(arena, (size_t)entry_bytes);
        femu_cel_val_t *vs = (femu_cel_val_t *)femu_arena_alloc(arena, (size_t)value_bytes);
        if (ents == NULL || vs == NULL) return false;
        for (size_t i = 0U; i < cnt; i++) {
          if (!femu_cel_val_from_firestore(fv->u.map_val.entries[i].value, arena, &vs[i])) {
            return false;
          }
          ents[i].key = fv->u.map_val.entries[i].key;
          ents[i].val = &vs[i];
        }
      }
      out_val->kind = FEMU_CEL_VAL_MAP;
      out_val->u.map_v.entries = ents;
      out_val->u.map_v.count = cnt;
      return true;
    }
  }
  return false;
}

bool femu_cel_make_firestore_resource(femu_slice_t database_id,
                                      femu_slice_t relative_doc_path,
                                      const femu_value_t *doc_fields_map,
                                      femu_arena_t *arena,
                                      femu_cel_val_t *out_resource) {
  if (doc_fields_map == NULL || arena == NULL || out_resource == NULL) return false;

  femu_slice_t segs[FEMU_CEL_MAX_PATH_SEGS];
  size_t scnt = 0U;
  segs[scnt++] = femu_slice_from_cstr("databases");
  segs[scnt++] = database_id.len > 0U ? database_id : femu_slice_from_cstr("(default)");
  segs[scnt++] = femu_slice_from_cstr("documents");

  femu_slice_t doc_id = femu_slice_from_cstr("");
  size_t p = 0U;
  while (p < relative_doc_path.len) {
    if (scnt >= FEMU_CEL_MAX_PATH_SEGS) return false;
    size_t st = p;
    p = femu_cel_slash_end(relative_doc_path.ptr, relative_doc_path.len, p);
    doc_id = femu_slice_from_bytes(relative_doc_path.ptr + st, p - st);
    segs[scnt++] = doc_id;
    if (p < relative_doc_path.len && relative_doc_path.ptr[p] == '/') p++;
  }

  femu_slice_t *p_arr = (femu_slice_t *)femu_arena_alloc(arena, scnt * sizeof(femu_slice_t));
  femu_cel_kv_t *ents =
      (femu_cel_kv_t *)femu_arena_alloc(arena, 3U * sizeof(femu_cel_kv_t));
  femu_cel_val_t *vs =
      (femu_cel_val_t *)femu_arena_alloc(arena, 3U * sizeof(femu_cel_val_t));
  if (p_arr == NULL || ents == NULL || vs == NULL) return false;
  memcpy(p_arr, segs, scnt * sizeof(femu_slice_t));

  if (!femu_cel_val_from_firestore(doc_fields_map, arena, &vs[0])) return false;
  vs[1] = make_str_val(doc_id);
  memset(&vs[2], 0, sizeof(vs[2]));
  vs[2].kind = FEMU_CEL_VAL_PATH;
  vs[2].u.path_v.segs = p_arr;
  vs[2].u.path_v.count = scnt;

  ents[0].key = femu_slice_from_cstr("data");
  ents[0].val = &vs[0];
  ents[1].key = femu_slice_from_cstr("id");
  ents[1].val = &vs[1];
  ents[2].key = femu_slice_from_cstr("__name__");
  ents[2].val = &vs[2];

  memset(out_resource, 0, sizeof(*out_resource));
  out_resource->kind = FEMU_CEL_VAL_MAP;
  out_resource->u.map_v.entries = ents;
  out_resource->u.map_v.count = 3U;
  return true;
}

#define CEL_METHOD_LITERAL(...) ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (__VA_ARGS__)))

static const char *method_to_str(femu_cel_method_t m)
  _ensures((m == 0 || m > 4) ==> return == CEL_METHOD_LITERAL(103y :: 101y :: 116y :: 0y :: []))
  _ensures(m == 1 ==> return == CEL_METHOD_LITERAL(108y :: 105y :: 115y :: 116y :: 0y :: []))
  _ensures(m == 2 ==> return == CEL_METHOD_LITERAL(99y :: 114y :: 101y :: 97y :: 116y :: 101y :: 0y :: []))
  _ensures(m == 3 ==> return == CEL_METHOD_LITERAL(117y :: 112y :: 100y :: 97y :: 116y :: 101y :: 0y :: []))
  _ensures(m == 4 ==> return == CEL_METHOD_LITERAL(100y :: 101y :: 108y :: 101y :: 116y :: 101y :: 0y :: []))
{
  switch (m) {
    case FEMU_CEL_METHOD_GET:    return "get";
    case FEMU_CEL_METHOD_LIST:   return "list";
    case FEMU_CEL_METHOD_CREATE: return "create";
    case FEMU_CEL_METHOD_UPDATE: return "update";
    case FEMU_CEL_METHOD_DELETE: return "delete";
  }
  return "get";
}

#undef CEL_METHOD_LITERAL

femu_cel_err_t femu_cel_evaluate(const femu_cel_ruleset_t *rules,
                                 const femu_cel_eval_req_t *req,
                                 femu_arena_t *arena,
                                 femu_cel_eval_res_t *out_res) {
  if (req == NULL || arena == NULL || out_res == NULL) return FEMU_CEL_ERR_SYNTAX;
  memset(out_res, 0, sizeof(*out_res));

  /* Unconfigured rules allow all requests (Fireemu default behavior) */
  if (rules == NULL) {
    out_res->decision = FEMU_CEL_DECISION_ALLOW;
    return FEMU_CEL_OK;
  }

  cel_vm_t *vm = (cel_vm_t *)calloc(1U, sizeof(cel_vm_t));
  if (vm == NULL) return FEMU_CEL_ERR_OOM;

  const femu_cel_program_t *program = rules->program;
  vm->rs = program;
  vm->req = req;
  vm->arena = arena;
  vm->expr_max = femu_cel_budget_or(req->expr_budget, FEMU_CEL_DEFAULT_EXPR_BUDGET);
  vm->doc_reads_max = femu_cel_budget_or(req->max_doc_reads, req->service == FEMU_CEL_SERVICE_STORAGE
                                                                 ? FEMU_CEL_DOC_READS_STORAGE
                                                                 : FEMU_CEL_DOC_READS_SINGLE);

  /* Build `resource` (`null` when absent) */
  if (req->has_existing_resource && req->existing_resource != NULL) {
    vm->res_val = *req->existing_resource;
  } else {
    vm->res_val.kind = FEMU_CEL_VAL_NULL;
  }

  /* Build `request` map: `auth`, `method`, `path`, `time`, `query`, and optional `resource` */
  femu_cel_kv_t *req_ents =
      (femu_cel_kv_t *)femu_arena_alloc(arena, 6U * sizeof(femu_cel_kv_t));
  femu_cel_val_t *req_vs = (femu_cel_val_t *)femu_arena_alloc(arena, 6U * sizeof(femu_cel_val_t));
  if (req_ents == NULL || req_vs == NULL) {
    free(vm);
    return FEMU_CEL_ERR_OOM;
  }
  size_t rcnt = 0U;

  /* 1. `request.auth` */
  memset(&req_vs[rcnt], 0, sizeof(req_vs[rcnt]));
  if (req->auth.present) {
    femu_cel_kv_t *a_ents = (femu_cel_kv_t *)femu_arena_alloc(arena, 2U * sizeof(femu_cel_kv_t));
    femu_cel_val_t *a_vs = (femu_cel_val_t *)femu_arena_alloc(arena, 2U * sizeof(femu_cel_val_t));
    if (a_ents == NULL || a_vs == NULL) {
      free(vm);
      return FEMU_CEL_ERR_OOM;
    }
    a_vs[0] = make_str_val(req->auth.uid);
    if (req->auth.token_map != NULL) {
      a_vs[1] = *req->auth.token_map;
    } else {
      femu_cel_kv_t *t_ents = (femu_cel_kv_t *)femu_arena_alloc(arena, 1U * sizeof(femu_cel_kv_t));
      femu_cel_val_t *t_vs = (femu_cel_val_t *)femu_arena_alloc(arena, 1U * sizeof(femu_cel_val_t));
      if (t_ents == NULL || t_vs == NULL) {
        free(vm);
        return FEMU_CEL_ERR_OOM;
      }
      t_vs[0] = make_str_val(req->auth.uid);
      t_ents[0].key = femu_slice_from_cstr("sub");
      t_ents[0].val = &t_vs[0];
      memset(&a_vs[1], 0, sizeof(a_vs[1]));
      a_vs[1].kind = FEMU_CEL_VAL_MAP;
      a_vs[1].u.map_v.entries = t_ents;
      a_vs[1].u.map_v.count = 1U;
    }
    a_ents[0].key = femu_slice_from_cstr("uid");
    a_ents[0].val = &a_vs[0];
    a_ents[1].key = femu_slice_from_cstr("token");
    a_ents[1].val = &a_vs[1];
    req_vs[rcnt].kind = FEMU_CEL_VAL_MAP;
    req_vs[rcnt].u.map_v.entries = a_ents;
    req_vs[rcnt].u.map_v.count = 2U;
  } else {
    req_vs[rcnt].kind = FEMU_CEL_VAL_NULL;
  }
  req_ents[rcnt].key = femu_slice_from_cstr("auth");
  req_ents[rcnt].val = &req_vs[rcnt];
  rcnt++;

  /* 2. `request.method` */
  req_vs[rcnt] = make_str_val(femu_slice_from_cstr(method_to_str(req->method)));
  req_ents[rcnt].key = femu_slice_from_cstr("method");
  req_ents[rcnt].val = &req_vs[rcnt];
  rcnt++;

  /* 3. `request.path` (undetermined under `abstract_path` query proofs, EXCEPT Storage `list`
   *    without delimiter (`FEMU_CEL_ABSTRACT_LIST_PREFIX`) which exposes concrete prefix `Path`
   *    without trailing `/`, matching `eval.rs:93-97` `STORAGE-RULES-S9`!) */
  memset(&req_vs[rcnt], 0, sizeof(req_vs[rcnt]));
  if (req->abstract_path) {
    if (req->service == FEMU_CEL_SERVICE_STORAGE && req->path_seg_count >= 1U &&
        femu_slice_eq(req->path_segs[req->path_seg_count - 1U],
                      femu_slice_from_cstr(FEMU_CEL_ABSTRACT_LIST_PREFIX))) {
      req_vs[rcnt].kind = FEMU_CEL_VAL_PATH;
      req_vs[rcnt].u.path_v.segs = req->path_segs;
      req_vs[rcnt].u.path_v.count = req->path_seg_count - 1U;
    } else {
      req_vs[rcnt] = make_soft_err();
    }
  } else {
    req_vs[rcnt].kind = FEMU_CEL_VAL_PATH;
    req_vs[rcnt].u.path_v.segs = req->path_segs;
    req_vs[rcnt].u.path_v.count = req->path_seg_count;
  }
  req_ents[rcnt].key = femu_slice_from_cstr("path");
  req_ents[rcnt].val = &req_vs[rcnt];
  rcnt++;

  /* 4. `request.time` */
  memset(&req_vs[rcnt], 0, sizeof(req_vs[rcnt]));
  req_vs[rcnt].kind = FEMU_CEL_VAL_TIMESTAMP;
  req_vs[rcnt].u.time_ns = req->request_time;
  req_ents[rcnt].key = femu_slice_from_cstr("time");
  req_ents[rcnt].val = &req_vs[rcnt];
  rcnt++;

  /* 5. `request.query` (`limit`, `offset`): a Firestore `list` has one; every other request
   *    has no such member at all, so reading it raises and `request.keys()` does not list it
   *    (`eval.rs:873`; absent on Storage per `storage.rs:2876`). */
  if (req->service != FEMU_CEL_SERVICE_STORAGE && req->method == FEMU_CEL_METHOD_LIST &&
      req->request_query != NULL && req->request_query->kind == FEMU_CEL_VAL_MAP) {
    req_vs[rcnt] = *req->request_query;
    req_ents[rcnt].key = femu_slice_from_cstr("query");
    req_ents[rcnt].val = &req_vs[rcnt];
    rcnt++;
  } else if (req->service != FEMU_CEL_SERVICE_STORAGE && req->method == FEMU_CEL_METHOD_LIST) {
    femu_cel_kv_t *q_ents = (femu_cel_kv_t *)femu_arena_alloc(arena, 2U * sizeof(femu_cel_kv_t));
    femu_cel_val_t *q_vs = (femu_cel_val_t *)femu_arena_alloc(arena, 2U * sizeof(femu_cel_val_t));
    if (q_ents == NULL || q_vs == NULL) {
      free(vm);
      return FEMU_CEL_ERR_OOM;
    }
    size_t qcnt = 0U;
    memset(&q_vs[qcnt], 0, sizeof(q_vs[qcnt]));
    if (req->has_query_limit) q_vs[qcnt] = make_int_val(req->query_limit);
    else q_vs[qcnt].kind = FEMU_CEL_VAL_NULL;
    q_ents[qcnt].key = femu_slice_from_cstr("limit");
    q_ents[qcnt].val = &q_vs[qcnt];
    qcnt++;

    memset(&q_vs[qcnt], 0, sizeof(q_vs[qcnt]));
    /* A query that names no offset has offset 0, not null (`rules.rs:2115` `query_value`) */
    q_vs[qcnt] = make_int_val(req->has_query_offset ? req->query_offset : 0LL);
    q_ents[qcnt].key = femu_slice_from_cstr("offset");
    q_ents[qcnt].val = &q_vs[qcnt];
    qcnt++;

    memset(&req_vs[rcnt], 0, sizeof(req_vs[rcnt]));
    req_vs[rcnt].kind = FEMU_CEL_VAL_MAP;
    req_vs[rcnt].u.map_v.entries = q_ents;
    req_vs[rcnt].u.map_v.count = qcnt;
    req_ents[rcnt].key = femu_slice_from_cstr("query");
    req_ents[rcnt].val = &req_vs[rcnt];
    rcnt++;
  }

  /* 6. `request.resource` (absent on `get`/`list`, present on `create`/`update`/`delete` when set) */
  if (req->include_request_resource) {
    memset(&req_vs[rcnt], 0, sizeof(req_vs[rcnt]));
    if (req->has_request_resource && req->request_resource != NULL) {
      req_vs[rcnt] = *req->request_resource;
    } else {
      req_vs[rcnt].kind = FEMU_CEL_VAL_NULL;
    }
    req_ents[rcnt].key = femu_slice_from_cstr("resource");
    req_ents[rcnt].val = &req_vs[rcnt];
    rcnt++;
  }

  vm->req_map.kind = FEMU_CEL_VAL_MAP;
  vm->req_map.u.map_v.entries = req_ents;
  vm->req_map.u.map_v.count = rcnt;

  if (req->coverage) {
    req->coverage->serial++;
    req->coverage->evaluated_line = 0;
  }
  size_t saved_arena_max = arena->max_total_bytes;
  const size_t cel_budget = (size_t)64U << 20;
  size_t cel_cap = arena->total_used <= SIZE_MAX - cel_budget ? arena->total_used + cel_budget : SIZE_MAX;
  if (cel_cap < arena->max_total_bytes) arena->max_total_bytes = cel_cap;
  uint8_t agg = 0U;
  for (uint32_t s = 0U; s < program->service_count; s++) {
    if (program->services[s].kind != req->service) continue;
    for (uint32_t b = 0U; b < program->services[s].block_count; b++) {
      uint8_t sub = eval_match_tree(vm, &program->services[s].blocks[b], 0U, program->rules_version);
      if (sub == 3U) {
        agg = 3U;
        break;
      }
      agg = FemuCelSpec_cel_or4(agg, sub);
      if (agg == 1U) break;
    }
    /* A service whose walk ran out of the document-access budget and granted nothing denies the request; the next
     * service block is not consulted (reference `eval.rs` `evaluate`, `Err(EvalError::Budget)`). */
    agg = femu_cel_service_result(agg, vm->doc_budget_raised);
    if (agg == 1U || agg == 3U) break;
  }
  arena->max_total_bytes = saved_arena_max;

  out_res->expressions_evaluated = vm->expr_used;
  out_res->max_call_depth = vm->max_call_depth;
  out_res->doc_reads_charged = vm->doc_reads_used;
  out_res->absent_resource_used = vm->absent_resource_used;
  static const femu_cel_decision_t kDecisions[4] = {FEMU_CEL_DECISION_DENY, FEMU_CEL_DECISION_ALLOW,
                                                     FEMU_CEL_DECISION_SOFT_ERROR, FEMU_CEL_DECISION_HARD_ERROR};
  out_res->decision = kDecisions[femu_cel_decision_of(agg)];

  free(vm);
  return FEMU_CEL_OK;
}
