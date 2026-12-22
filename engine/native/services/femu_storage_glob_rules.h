#ifndef FEMU_STORAGE_GLOB_RULES_H
#define FEMU_STORAGE_GLOB_RULES_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

typedef enum { SG_LITERAL, SG_ONE, SG_CLASS, SG_ANY_CHAR, SG_SPLIT, SG_JUMP, SG_MATCH } sg_op_t;
typedef enum { SG_RAW_LITERAL, SG_RAW_SEGMENT, SG_RAW_ANY, SG_RAW_ONE, SG_RAW_CLASS, SG_RAW_OPEN, SG_RAW_CLOSE,
               SG_RAW_COMMA } sg_raw_kind_t;

struct femu_st_glob_inst {
  sg_op_t op;
  bool negated;
  uint32_t a; /* The literal, first split target, jump target or first range. */
  uint32_t b; /* The second split target or range count. */
};

/* Decode the sequence whose width femu_utf8_step returned. Invalid starts consume a single byte. */
static inline uint32_t sg_next_char(_array const uint8_t *bytes, size_t length, size_t at, size_t width, _out size_t *next)
  _requires(length <= bytes._length && at < length && width <= 4 && width <= length - at)
  _ensures(*next == at + (width == 0 ? 1 : width) && at < *next && *next <= length)
  _ensures(width == 0 ==> return == 65533)
  _ensures(width == 1 ==> (_specint)return == (_specint)bytes[at])
  _ensures(width == 2 ==> (_specint)return == (_specint)bytes[at] % 32 * 64 + (_specint)bytes[at + 1] % 64)
  _ensures(width == 3 ==> (_specint)return == (_specint)bytes[at] % 16 * 4096 + (_specint)bytes[at + 1] % 64 * 64 +
                          (_specint)bytes[at + 2] % 64)
  _ensures(width == 4 ==> (_specint)return == (_specint)bytes[at] % 8 * 262144 + (_specint)bytes[at + 1] % 64 * 4096 +
                          (_specint)bytes[at + 2] % 64 * 64 + (_specint)bytes[at + 3] % 64)
{
  (void)length;
  *next = at + (width == 0U ? 1U : width);
  if (width == 0U) return 0xFFFDU;
  uint32_t a = bytes[at];
  if (width == 1U) return a;
  uint32_t b = bytes[at + 1U] % 64U;
  if (width == 2U) return (a % 32U) * 64U + b;
  uint32_t c = bytes[at + 2U] % 64U;
  if (width == 3U) return (a % 16U) * 4096U + b * 64U + c;
  return (a % 8U) * 262144U + b * 4096U + c * 64U + bytes[at + 3U] % 64U;
}

/* The first opening bracket, including escaped brackets. It decides whether to build the member tables at all. */
static inline size_t sg_first_class(_array const uint32_t *chars, size_t len)
  _requires(len <= chars._length)
  _ensures(return <= len && (return < len ==> chars[return] == 91))
  _ensures(_forall(size_t k, k < return ==> chars[k] != 91))
{
  size_t i = 0U;
  while (i < len)
    _invariant(i <= len && len <= chars._length)
    _invariant(_forall(size_t k, k < i ==> chars[k] != 91))
    _decreases(len - i)
  {
    if (chars[i] == '[') return i;
    i++;
  }
  return len;
}

/* Skip an optional negation. The first ']' after that is itself a member. */
static inline size_t sg_class_start(_array const uint32_t *chars, size_t len, size_t start, _out bool *negated)
  _requires(start < len && len <= chars._length)
  _ensures(*negated == (start + 1 < len && (chars[start + 1] == 33 || chars[start + 1] == 94)))
  _ensures(return == start + (*negated ? 2 : 1) && return <= len)
{
  size_t at = start + 1U;
  *negated = at < len && (chars[at] == '!' || chars[at] == '^');
  return *negated ? at + 1U : at;
}

/* A closing bracket ends a nonempty class. A failed or exhausted member has no continuation. */
static inline size_t sg_class_close(uint32_t c, size_t at, size_t len, size_t after, size_t continuation, size_t none)
  _requires(at < len)
  _ensures(return == (c == 93 ? at + 1 : after < len && after != none ? continuation : none))
{
  if (c == ']') return at + 1U;
  return after != none && after < len ? continuation : none;
}

/* A single star stays in its path segment, two or more also cross '/'. */
static inline size_t sg_after_stars(_array const uint32_t *chars, size_t len, size_t at)
  _requires(at < len && len <= chars._length && chars[at] == 42)
  _ensures(at < return && return <= len && (return < len ==> chars[return] != 42))
  _ensures(_forall(size_t j, (at <= j && j < return) ==> chars[j] == 42))
{
  size_t i = at + 1U;
  while (i < len)
    _invariant(at < i && i <= len && len <= chars._length)
    _invariant(_forall(size_t j, (at <= j && j < i) ==> chars[j] == 42))
    _decreases(len - i)
  {
    if (chars[i] != '*') return i;
    i++;
  }
  return len;
}

/* Dispatch characters that do not start a class, an escape or a star run. */
static inline sg_raw_kind_t sg_plain_kind(uint32_t c)
  _ensures(return == (c == 63 ? 3 : c == 123 ? 5 : c == 125 ? 6 : c == 44 ? 7 : 0))
{
  if (c == '?') return SG_RAW_ONE;
  if (c == '{') return SG_RAW_OPEN;
  if (c == '}') return SG_RAW_CLOSE;
  if (c == ',') return SG_RAW_COMMA;
  return SG_RAW_LITERAL;
}

/* Tokens and brace indices need one extra cell. The range table also holds the slash range. */
static inline bool sg_workspace_fits(size_t len, size_t token_cells, size_t index_cells, size_t range_cells)
  _ensures(return == (len < token_cells && len < index_cells && (_specint)len + 2 <= (_specint)range_cells))
{
  return len < token_cells && len < index_cells && len < range_cells && range_cells - len >= 2U;
}

/* The worst case is five instructions per token plus MATCH. Both jump targets and the pending stack must fit. */
static inline bool sg_program_fits(uint64_t tokens, uint64_t program_cells, uint64_t stack_cells)
  _ensures(return == (tokens <= 858993458 && 5 * (_specint)tokens + 1 <= (_specint)program_cells &&
                      10 * (_specint)tokens + 3 <= (_specint)stack_cells))
{
  if (tokens > 858993458U) return false;
  uint64_t instructions = 5U * tokens + 1U;
  return instructions <= program_cells && 2U * instructions + 1U <= stack_cells;
}

/* A literal slash after a double star is absorbed into the directory matcher. */
static inline bool sg_directory(sg_raw_kind_t kind, uint32_t c)
  _ensures(return == (kind == 0 && c == 47))
{
  return kind == SG_RAW_LITERAL && c == '/';
}

static inline struct femu_st_glob_inst sg_emit(sg_op_t op, uint32_t a, uint32_t b, bool negated)
  _ensures(return.op == op && return.a == a && return.b == b && return.negated == negated)
{
  struct femu_st_glob_inst ins = {op, negated, a, b};
  return ins;
}

/* Advance the generation and clear stale marks before reusing generation 1. */
static inline uint32_t sg_clear(_array uint32_t *seen, size_t len, uint32_t generation)
  _requires(len <= seen._length)
  _ensures(return == (generation == 4294967295 ? 1 : generation + 1))
  _ensures(seen._length == _old(seen._length))
  _ensures(_forall(size_t k, k < seen._length ==> seen[k] == ((k < len && generation == 4294967295) ? 0 : _old(seen[k]))))
{
  if (generation != UINT32_MAX) return generation + 1U;
  size_t i = 0U;
  while (i < len)
    _invariant(i <= len && len <= seen._length && seen._length == _old(seen._length))
    _invariant(_forall(size_t k, k < i ==> seen[k] == 0))
    _invariant(_forall(size_t k, (i <= k && k < seen._length) ==> seen[k] == _old(seen[k])))
    _decreases(len - i)
  {
    seen[i] = 0U;
    i++;
  }
  return 1U;
}

/* Number of threads to visit, including the current instruction unless already marked. */
static inline uint32_t sg_visit(sg_op_t op, uint32_t mark, uint32_t generation)
  _ensures(return == (mark == generation ? 0 : op == 4 ? 3 : op == 5 ? 2 : 1))
{
  if (mark == generation) return 0U;
  if (op == SG_SPLIT) return 3U;
  if (op == SG_JUMP) return 2U;
  return 1U;
}

/* A class cannot consume a slash, even if negated. */
static inline bool sg_steps(sg_op_t op, uint32_t literal, bool negated, bool member, uint32_t c)
  _ensures(return == (op == 0 ? literal == c : op == 1 ? c != 47 : op == 2 ? c != 47 && member != negated : op == 3))
{
  if (op == SG_LITERAL) return literal == c;
  if (op == SG_ONE) return c != '/';
  if (op == SG_CLASS) return c != '/' && member != negated;
  return op == SG_ANY_CHAR;
}

#endif
