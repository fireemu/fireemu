#ifndef FEMU_RTDB_RULES_PARSER_SCAN_H
#define FEMU_RTDB_RULES_PARSER_SCAN_H

#include "femu_rtdb_rules_token_scan.h"

/* Deferred refusals are ordered left to right, then outermost first. Equal ranges keep their original reason. */
static inline bool femu_rtdb_parser_refusal(bool recorded, uint32_t previous, uint32_t previous_end, size_t start, size_t end)
  _ensures(return == (!recorded || start < previous || (start == previous && end > previous_end)))
{
  if (!recorded || start < previous) return true;
  return start == previous && end > previous_end;
}

#define FEMU_RTDB_PEEK_STOP 0U
#define FEMU_RTDB_PEEK_REUSE 1U
#define FEMU_RTDB_PEEK_LEX 2U

/* A failed parse cannot reuse a cached token. */
static inline uint8_t femu_rtdb_parser_peek(bool failed, bool cached)
  _ensures(return == (failed ? 0 : cached ? 1 : 2))
{
  if (failed) return FEMU_RTDB_PEEK_STOP;
  return cached ? FEMU_RTDB_PEEK_REUSE : FEMU_RTDB_PEEK_LEX;
}

/* A punctuator number has no meaning on other token kinds. In particular zero need not mean the first punctuator. */
static inline bool femu_rtdb_parser_punct(uint8_t kind, uint8_t actual, uint8_t wanted)
  _ensures(return == (kind == TOK_PUNCT && actual == wanted))
{
  return kind == TOK_PUNCT && actual == wanted;
}

/* A slash after an operand or closing bracket is division. In operand position it starts a regular expression. */
static inline bool femu_rtdb_parser_regex_next(uint8_t kind, uint8_t punct)
  _ensures(return == (!(kind == TOK_NUMBER || kind == TOK_STR || kind == TOK_STR_UNITS || kind == TOK_REGEX ||
                        kind == TOK_NAME || (kind == TOK_PUNCT && (punct == FEMU_RTDB_RULES_PUNCT_RPAREN || punct == FEMU_RTDB_RULES_PUNCT_RBRACKET)))))
{
  if (kind <= TOK_NAME) return false;
  if (kind != TOK_PUNCT) return true;
  return punct != FEMU_RTDB_RULES_PUNCT_RPAREN && punct != FEMU_RTDB_RULES_PUNCT_RBRACKET;
}

#define FEMU_RTDB_PARSE_INVALID 0U
#define FEMU_RTDB_PARSE_VALUE 1U
#define FEMU_RTDB_PARSE_GROUP 2U

/* An XML attribute following @ is a name, a star or a bracketed expression. */
static inline uint8_t femu_rtdb_parser_attribute(uint8_t kind, uint8_t punct)
  _ensures(return == (kind == TOK_NAME || (kind == TOK_PUNCT && punct == FEMU_RTDB_RULES_PUNCT_MUL) ? 1 :
                      kind == TOK_PUNCT && punct == FEMU_RTDB_RULES_PUNCT_LBRACKET ? 2 : 0))
{
  if (kind == TOK_NAME) return FEMU_RTDB_PARSE_VALUE;
  if (kind != TOK_PUNCT) return FEMU_RTDB_PARSE_INVALID;
  if (punct == FEMU_RTDB_RULES_PUNCT_MUL) return FEMU_RTDB_PARSE_VALUE;
  return punct == FEMU_RTDB_RULES_PUNCT_LBRACKET ? FEMU_RTDB_PARSE_GROUP : FEMU_RTDB_PARSE_INVALID;
}

/* At the start of an object entry the closing brace ends the list, and a regex is never a property id. */
static inline uint8_t femu_rtdb_parser_property(uint8_t kind, uint8_t punct)
  _ensures(return == (kind == TOK_PUNCT && punct == FEMU_RTDB_RULES_PUNCT_RBRACE ? 2 :
                      kind == TOK_NAME || kind == TOK_STR || kind == TOK_STR_UNITS || kind == TOK_NUMBER ? 1 : 0))
{
  if (kind == TOK_PUNCT && punct == FEMU_RTDB_RULES_PUNCT_RBRACE) return FEMU_RTDB_PARSE_GROUP;
  if (kind == TOK_NAME || kind <= TOK_STR_UNITS) return FEMU_RTDB_PARSE_VALUE;
  return FEMU_RTDB_PARSE_INVALID;
}

#define FEMU_RTDB_PARSE_STOP 0U
#define FEMU_RTDB_PARSE_MEMBER 1U
#define FEMU_RTDB_PARSE_INDEX 2U
#define FEMU_RTDB_PARSE_CALL 3U

static inline uint8_t femu_rtdb_parser_member(uint8_t kind, uint8_t punct)
  _ensures(return == (kind != TOK_PUNCT ? 0 : punct == FEMU_RTDB_RULES_PUNCT_DOT ? 1 :
                      punct == FEMU_RTDB_RULES_PUNCT_LBRACKET ? 2 : punct == FEMU_RTDB_RULES_PUNCT_LPAREN ? 3 : 0))
{
  if (kind != TOK_PUNCT) return FEMU_RTDB_PARSE_STOP;
  if (punct == FEMU_RTDB_RULES_PUNCT_DOT) return FEMU_RTDB_PARSE_MEMBER;
  if (punct == FEMU_RTDB_RULES_PUNCT_LBRACKET) return FEMU_RTDB_PARSE_INDEX;
  return punct == FEMU_RTDB_RULES_PUNCT_LPAREN ? FEMU_RTDB_PARSE_CALL : FEMU_RTDB_PARSE_STOP;
}

/* Postfix update operators cannot cross a line break. */
static inline bool femu_rtdb_parser_postfix(uint8_t kind, uint8_t punct, bool newline)
  _ensures(return == (kind == TOK_PUNCT && !newline && (punct == FEMU_RTDB_RULES_PUNCT_DEC || punct == FEMU_RTDB_RULES_PUNCT_INC)))
{
  if (kind != TOK_PUNCT || newline) return false;
  return punct == FEMU_RTDB_RULES_PUNCT_DEC || punct == FEMU_RTDB_RULES_PUNCT_INC;
}

#define FEMU_RTDB_PARSE_OPERAND 0U
#define FEMU_RTDB_PARSE_NOT 1U
#define FEMU_RTDB_PARSE_NEG 2U
#define FEMU_RTDB_PARSE_UPDATE 3U
#define FEMU_RTDB_PARSE_REFUSE 4U

/* Unary update parses a member expression. The other prefix operators take a complete unary operand. */
static inline uint8_t femu_rtdb_parser_unary(uint8_t kind, uint8_t punct)
  _ensures(return == (kind != TOK_PUNCT ? 0 : punct == FEMU_RTDB_RULES_PUNCT_NOT ? 1 : punct == FEMU_RTDB_RULES_PUNCT_SUB ? 2 :
                      punct == FEMU_RTDB_RULES_PUNCT_DEC || punct == FEMU_RTDB_RULES_PUNCT_INC ? 3 :
                      punct == FEMU_RTDB_RULES_PUNCT_BIT_NOT || punct == FEMU_RTDB_RULES_PUNCT_ADD ? 4 : 0))
{
  if (kind != TOK_PUNCT) return FEMU_RTDB_PARSE_OPERAND;
  if (punct == FEMU_RTDB_RULES_PUNCT_NOT) return FEMU_RTDB_PARSE_NOT;
  if (punct == FEMU_RTDB_RULES_PUNCT_SUB) return FEMU_RTDB_PARSE_NEG;
  if (punct == FEMU_RTDB_RULES_PUNCT_DEC || punct == FEMU_RTDB_RULES_PUNCT_INC) return FEMU_RTDB_PARSE_UPDATE;
  if (punct == FEMU_RTDB_RULES_PUNCT_BIT_NOT || punct == FEMU_RTDB_RULES_PUNCT_ADD) return FEMU_RTDB_PARSE_REFUSE;
  return FEMU_RTDB_PARSE_OPERAND;
}

#define FEMU_RTDB_PARSE_PAIR 0U
#define FEMU_RTDB_PARSE_CHAIN 1U
#define FEMU_RTDB_PARSE_APPEND 2U

/* Flatten only an existing chain with the same associative operator on its left. */
static inline uint8_t femu_rtdb_parser_binary(int op, uint8_t left_kind, uint8_t left_op)
  _ensures(return == (op == 0 || op == 11 || op == 12 ?
                      (left_kind == FEMU_RTDB_RULES_EXPR_CHAIN && op == left_op ? 2 : 1) : 0))
{
  if (op != FEMU_RTDB_RULES_OP_ADD && op != FEMU_RTDB_RULES_OP_OR && op != FEMU_RTDB_RULES_OP_AND) return FEMU_RTDB_PARSE_PAIR;
  if (left_kind == FEMU_RTDB_RULES_EXPR_CHAIN && op == left_op) return FEMU_RTDB_PARSE_APPEND;
  return FEMU_RTDB_PARSE_CHAIN;
}

#define FEMU_RTDB_PARSE_EXPLICIT 1U
#define FEMU_RTDB_PARSE_IMPLICIT 2U

/* Even after a line break, an explicit semicolon is consumed. */
static inline uint8_t femu_rtdb_parser_terminator(uint8_t kind, uint8_t punct, bool newline)
  _ensures(return == (kind == TOK_PUNCT && punct == FEMU_RTDB_RULES_PUNCT_SEMICOLON ? 1 :
                      newline || kind == TOK_END || (kind == TOK_PUNCT && punct == FEMU_RTDB_RULES_PUNCT_RBRACE) ? 2 : 0))
{
  if (kind == TOK_PUNCT && punct == FEMU_RTDB_RULES_PUNCT_SEMICOLON) return FEMU_RTDB_PARSE_EXPLICIT;
  if (newline || kind == TOK_END) return FEMU_RTDB_PARSE_IMPLICIT;
  return kind == TOK_PUNCT && punct == FEMU_RTDB_RULES_PUNCT_RBRACE ? FEMU_RTDB_PARSE_IMPLICIT : FEMU_RTDB_PARSE_INVALID;
}

/* A label candidate is a bare name, so a parenthesized name cannot absorb a following colon. */
static inline bool femu_rtdb_parser_label(uint8_t kind, uint32_t at, uint32_t start, size_t statement)
  _ensures(return == (kind == FEMU_RTDB_RULES_EXPR_NAME && at == statement && start == statement))
{
  return kind == FEMU_RTDB_RULES_EXPR_NAME && at == start && at == statement;
}

/* A child append links from the old tail. Only an empty list changes its first child. */
static inline uint32_t femu_rtdb_parser_attach(uint32_t *first, uint32_t *last, uint32_t *count, uint32_t child)
  _requires(*count < 4294967295)
  _ensures(return == _old(*last) && *last == child && *count == _old(*count) + 1)
  _ensures(*first == (return == 4294967295 ? child : _old(*first)))
{
  uint32_t tail = *last;
  if (tail == UINT32_MAX) *first = child;
  *last = child;
  *count = *count + 1U;
  return tail;
}

/* Enter a recursive operand. The reader records the first excessive depth, but never recurses into it. */
static inline bool femu_rtdb_parser_enter(uint32_t *depth)
  _ensures(return == (_old(*depth) < 600))
  _ensures(*depth == (_old(*depth) == 4294967295 ? 4294967295 : _old(*depth) + 1))
{
  if (*depth == UINT32_MAX) return false;
  *depth = *depth + 1U;
  return *depth <= FEMU_RTDB_RULES_MAX_EXPRESSION_DEPTH;
}

/* Each pending entry is one node on the explicit traversal stack. Zero signals a malformed tree or a counter overflow. */
static inline uint32_t femu_rtdb_parser_child_depth(size_t pending, uint32_t nodes, uint32_t parent)
  _ensures(return == (pending >= nodes || parent >= nodes ? 0 : parent + 1))
  _ensures(return <= nodes && (return != 0 ==> (pending < nodes && return > parent)))
{
  if (pending >= nodes || parent >= nodes) return 0U;
  return parent + 1U;
}

#define FEMU_RTDB_SCRIPT_TREE 0U
#define FEMU_RTDB_SCRIPT_OOM 1U
#define FEMU_RTDB_SCRIPT_SYNTAX 2U
#define FEMU_RTDB_SCRIPT_MULTIPLE 3U
#define FEMU_RTDB_SCRIPT_EMPTY 4U
#define FEMU_RTDB_SCRIPT_STATEMENT 5U
#define FEMU_RTDB_SCRIPT_REFUSED 6U

/* Parsing the whole input comes before reporting a forbidden subexpression. Among completed scripts the statement count wins. */
static inline uint8_t femu_rtdb_parser_script(bool failed, bool oom, size_t count, uint32_t first, bool refused)
  _ensures(return == (failed ? (oom ? 1 : 2) : count > 1 ? 3 : count == 0 ? 4 : first == 4294967295 ? 5 : refused ? 6 : 0))
{
  if (failed) return oom ? FEMU_RTDB_SCRIPT_OOM : FEMU_RTDB_SCRIPT_SYNTAX;
  if (count > 1U) return FEMU_RTDB_SCRIPT_MULTIPLE;
  if (count == 0U) return FEMU_RTDB_SCRIPT_EMPTY;
  if (first == FEMU_RTDB_RULES_NONE) return FEMU_RTDB_SCRIPT_STATEMENT;
  return refused ? FEMU_RTDB_SCRIPT_REFUSED : FEMU_RTDB_SCRIPT_TREE;
}

/* A measured depth of zero denotes allocation failure, while an excessive nonzero depth gets the reader's empty-rule diagnostic. */
static inline uint8_t femu_rtdb_parser_measured(uint32_t depth)
  _ensures(return == (depth == 0 ? 1 : depth > 600 ? 4 : 0))
{
  if (depth == 0U) return FEMU_RTDB_SCRIPT_OOM;
  return depth > FEMU_RTDB_RULES_MAX_EXPRESSION_DEPTH ? FEMU_RTDB_SCRIPT_EMPTY : FEMU_RTDB_SCRIPT_TREE;
}

/* Preflight the four-byte pool bound and select which allocations can be transferred to the result. */
static inline uint8_t femu_rtdb_parser_result(size_t len, bool failed, bool oom)
  _ensures(return == (len > 1073741823 || (failed && oom) ? 1 : failed ? 2 : 0))
{
  if (len > UINT32_MAX / 4U) return FEMU_RTDB_SCRIPT_OOM;
  if (!failed) return FEMU_RTDB_SCRIPT_TREE;
  return oom ? FEMU_RTDB_SCRIPT_OOM : FEMU_RTDB_SCRIPT_SYNTAX;
}

static inline const char *update_operand_message(uint8_t kind, uint8_t punct)
  _ensures(kind == TOK_PUNCT && punct == FEMU_RTDB_RULES_PUNCT_DEC ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (73y :: 110y :: 118y :: 97y :: 108y :: 105y :: 100y :: 32y :: 100y :: 101y :: 99y :: 114y :: 101y :: 109y :: 101y :: 110y :: 116y :: 32y :: 111y :: 112y :: 101y :: 114y :: 97y :: 110y :: 100y :: 46y :: 0y :: []))))
  _ensures(kind != TOK_PUNCT || punct != FEMU_RTDB_RULES_PUNCT_DEC ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (73y :: 110y :: 118y :: 97y :: 108y :: 105y :: 100y :: 32y :: 105y :: 110y :: 99y :: 114y :: 101y :: 109y :: 101y :: 110y :: 116y :: 32y :: 111y :: 112y :: 101y :: 114y :: 97y :: 110y :: 100y :: 46y :: 0y :: []))))
{
  if (kind == TOK_PUNCT && punct == FEMU_RTDB_RULES_PUNCT_DEC) return "Invalid decrement operand.";
  return "Invalid increment operand.";
}

/* Include the refused prefix in the left operand's source range, keeping the original node and its diagnostic range. */
static inline uint32_t starting_at(uint32_t operand, uint32_t at, _out uint32_t *error_at, _out uint32_t *start)
  _ensures(return == operand && *error_at == at && *start == at)
{
  *error_at = at;
  *start = at;
  return operand;
}

/* Strings with unpaired surrogates retain their UTF-16 spelling. Regex tokens carry their own expression kind. */
static inline uint8_t femu_rtdb_parser_text_kind(uint8_t kind)
  _ensures(return == (kind == TOK_STR ? FEMU_RTDB_RULES_EXPR_STR :
                      kind == TOK_STR_UNITS ? FEMU_RTDB_RULES_EXPR_UNITS : FEMU_RTDB_RULES_EXPR_REGEX))
{
  if (kind == TOK_STR) return FEMU_RTDB_RULES_EXPR_STR;
  return kind == TOK_STR_UNITS ? FEMU_RTDB_RULES_EXPR_UNITS : FEMU_RTDB_RULES_EXPR_REGEX;
}

#endif
