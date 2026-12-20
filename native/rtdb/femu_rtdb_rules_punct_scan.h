#ifndef FEMU_RTDB_RULES_PUNCT_SCAN_H
#define FEMU_RTDB_RULES_PUNCT_SCAN_H
/* The operators and punctuators of the rules' expression reader (femu_rtdb_rules_parse.c) and what each is to it,
 * proved with C-with-PAL. */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "femu_rtdb_rules.h"
#include "pal.h"

/* The operators and punctuators of Rhino 1.7R4, longest first; `>` last, where a `>` is wanted. The rules refuse
 * most of them, but only once the whole expression is read, so they are read as there. One list makes the numbers
 * here and the reader's table of texts. */
#define FEMU_RTDB_RULES_PUNCTS(X)                                                                                      \
  X(USHR_ASSIGN, ">>>=") X(STRICT_EQ, "===") X(STRICT_NE, "!==") X(USHR, ">>>") X(SHL_ASSIGN, "<<=")                  \
  X(SHR_ASSIGN, ">>=") X(DEC, "--") X(INC, "++") X(EQ, "==") X(NE, "!=") X(LE, "<=") X(GE, ">=") X(AND, "&&")        \
  X(OR, "||") X(SHL, "<<") X(SHR, ">>") X(ADD_ASSIGN, "+=") X(SUB_ASSIGN, "-=") X(MUL_ASSIGN, "*=")                  \
  X(DIV_ASSIGN, "/=") X(REM_ASSIGN, "%=") X(BIT_AND_ASSIGN, "&=") X(BIT_OR_ASSIGN, "|=") X(BIT_XOR_ASSIGN, "^=")    \
  X(LPAREN, "(") X(RPAREN, ")") X(LBRACKET, "[") X(RBRACKET, "]") X(LBRACE, "{") X(RBRACE, "}") X(DOT, ".")         \
  X(COMMA, ",") X(SEMICOLON, ";") X(QUESTION, "?") X(COLON, ":") X(NOT, "!") X(ADD, "+") X(SUB, "-") X(MUL, "*")     \
  X(DIV, "/") X(REM, "%") X(LT, "<") X(ASSIGN, "=") X(BIT_AND, "&") X(BIT_OR, "|") X(BIT_XOR, "^") X(BIT_NOT, "~")  \
  X(AT, "@") X(GT, ">")

#define FEMU_RTDB_RULES_PUNCT_NAME(name, text) FEMU_RTDB_RULES_PUNCT_##name,
typedef enum { FEMU_RTDB_RULES_PUNCTS(FEMU_RTDB_RULES_PUNCT_NAME) FEMU_RTDB_RULES_PUNCT_COUNT } femu_rtdb_rules_punct_t;

#define PUNCT(name) (punct == FEMU_RTDB_RULES_PUNCT_##name)

/* Whether the punctuator assigns (`=`, `+=`, ...), which the rules refuse. */
static inline bool femu_rtdb_rules_punct_assigns(uint8_t punct)
  _ensures(return == (PUNCT(ASSIGN) || PUNCT(ADD_ASSIGN) || PUNCT(SUB_ASSIGN) || PUNCT(MUL_ASSIGN) || PUNCT(DIV_ASSIGN) ||
                      PUNCT(REM_ASSIGN) || PUNCT(BIT_AND_ASSIGN) || PUNCT(BIT_OR_ASSIGN) || PUNCT(BIT_XOR_ASSIGN) ||
                      PUNCT(SHL_ASSIGN) || PUNCT(SHR_ASSIGN) || PUNCT(USHR_ASSIGN)))
{
  return punct == FEMU_RTDB_RULES_PUNCT_ASSIGN || punct == FEMU_RTDB_RULES_PUNCT_USHR_ASSIGN ||
         punct == FEMU_RTDB_RULES_PUNCT_SHL_ASSIGN || punct == FEMU_RTDB_RULES_PUNCT_SHR_ASSIGN ||
         (punct >= FEMU_RTDB_RULES_PUNCT_ADD_ASSIGN && punct <= FEMU_RTDB_RULES_PUNCT_BIT_XOR_ASSIGN);
}

/* How tightly the binary operator `punct` binds (1 `||` to 10 `*`), 0 when it is none, and its operator in `*op`: -1
 * for one the rules refuse (the bitwise ones and the shifts), and for no operator. */
static inline uint8_t femu_rtdb_rules_punct_level(uint8_t punct, _out int *op)
  _ensures(return == (PUNCT(OR) ? 1 : PUNCT(AND) ? 2 : PUNCT(BIT_OR) ? 3 : PUNCT(BIT_XOR) ? 4 : PUNCT(BIT_AND) ? 5
                      : (PUNCT(EQ) || PUNCT(STRICT_EQ) || PUNCT(NE) || PUNCT(STRICT_NE)) ? 6
                      : (PUNCT(LT) || PUNCT(LE) || PUNCT(GT) || PUNCT(GE)) ? 7
                      : (PUNCT(SHL) || PUNCT(SHR) || PUNCT(USHR)) ? 8
                      : (PUNCT(ADD) || PUNCT(SUB)) ? 9 : (PUNCT(MUL) || PUNCT(DIV) || PUNCT(REM)) ? 10 : 0))
  _ensures(*op == (PUNCT(OR) ? (int)FEMU_RTDB_RULES_OP_OR : PUNCT(AND) ? (int)FEMU_RTDB_RULES_OP_AND
                   : (PUNCT(EQ) || PUNCT(STRICT_EQ)) ? (int)FEMU_RTDB_RULES_OP_EQ
                   : (PUNCT(NE) || PUNCT(STRICT_NE)) ? (int)FEMU_RTDB_RULES_OP_NE
                   : PUNCT(LT) ? (int)FEMU_RTDB_RULES_OP_LT : PUNCT(LE) ? (int)FEMU_RTDB_RULES_OP_LE
                   : PUNCT(GT) ? (int)FEMU_RTDB_RULES_OP_GT : PUNCT(GE) ? (int)FEMU_RTDB_RULES_OP_GE
                   : PUNCT(ADD) ? (int)FEMU_RTDB_RULES_OP_ADD : PUNCT(SUB) ? (int)FEMU_RTDB_RULES_OP_SUB
                   : PUNCT(MUL) ? (int)FEMU_RTDB_RULES_OP_MUL : PUNCT(DIV) ? (int)FEMU_RTDB_RULES_OP_DIV
                   : PUNCT(REM) ? (int)FEMU_RTDB_RULES_OP_REM : -1))
{
  *op = -1;
  if (punct == FEMU_RTDB_RULES_PUNCT_OR) { *op = (int)FEMU_RTDB_RULES_OP_OR; return 1U; }
  if (punct == FEMU_RTDB_RULES_PUNCT_AND) { *op = (int)FEMU_RTDB_RULES_OP_AND; return 2U; }
  if (punct == FEMU_RTDB_RULES_PUNCT_BIT_OR) return 3U;
  if (punct == FEMU_RTDB_RULES_PUNCT_BIT_XOR) return 4U;
  if (punct == FEMU_RTDB_RULES_PUNCT_BIT_AND) return 5U;
  if (punct == FEMU_RTDB_RULES_PUNCT_EQ || punct == FEMU_RTDB_RULES_PUNCT_STRICT_EQ) { *op = (int)FEMU_RTDB_RULES_OP_EQ; return 6U; }
  if (punct == FEMU_RTDB_RULES_PUNCT_NE || punct == FEMU_RTDB_RULES_PUNCT_STRICT_NE) { *op = (int)FEMU_RTDB_RULES_OP_NE; return 6U; }
  if (punct == FEMU_RTDB_RULES_PUNCT_LT) { *op = (int)FEMU_RTDB_RULES_OP_LT; return 7U; }
  if (punct == FEMU_RTDB_RULES_PUNCT_LE) { *op = (int)FEMU_RTDB_RULES_OP_LE; return 7U; }
  if (punct == FEMU_RTDB_RULES_PUNCT_GT) { *op = (int)FEMU_RTDB_RULES_OP_GT; return 7U; }
  if (punct == FEMU_RTDB_RULES_PUNCT_GE) { *op = (int)FEMU_RTDB_RULES_OP_GE; return 7U; }
  if (punct == FEMU_RTDB_RULES_PUNCT_SHL || punct == FEMU_RTDB_RULES_PUNCT_SHR || punct == FEMU_RTDB_RULES_PUNCT_USHR) return 8U;
  if (punct == FEMU_RTDB_RULES_PUNCT_ADD) { *op = (int)FEMU_RTDB_RULES_OP_ADD; return 9U; }
  if (punct == FEMU_RTDB_RULES_PUNCT_SUB) { *op = (int)FEMU_RTDB_RULES_OP_SUB; return 9U; }
  if (punct == FEMU_RTDB_RULES_PUNCT_MUL) { *op = (int)FEMU_RTDB_RULES_OP_MUL; return 10U; }
  if (punct == FEMU_RTDB_RULES_PUNCT_DIV) { *op = (int)FEMU_RTDB_RULES_OP_DIV; return 10U; }
  if (punct == FEMU_RTDB_RULES_PUNCT_REM) { *op = (int)FEMU_RTDB_RULES_OP_REM; return 10U; }
  return 0U;
}

/* The punctuators (`punct`) that end without the reader looking at the character after them. */
#define FEMU_RTDB_RULES_ENDS_ALONE                                                                                     \
  (punct < FEMU_RTDB_RULES_PUNCT_COUNT &&                                                                              \
   !(PUNCT(USHR) || PUNCT(EQ) || PUNCT(NE) || PUNCT(SHL) || PUNCT(SHR) || PUNCT(DOT) || PUNCT(COLON) || PUNCT(NOT) || \
     PUNCT(ADD) || PUNCT(SUB) || PUNCT(MUL) || PUNCT(DIV) || PUNCT(REM) || PUNCT(LT) || PUNCT(ASSIGN) ||              \
     PUNCT(BIT_AND) || PUNCT(BIT_OR) || PUNCT(BIT_XOR) || PUNCT(GT)))

static inline bool femu_rtdb_rules_punct_ends_alone(uint8_t punct)
  _ensures(return == FEMU_RTDB_RULES_ENDS_ALONE)
{
  if (punct >= FEMU_RTDB_RULES_PUNCT_LPAREN)
    return (punct <= FEMU_RTDB_RULES_PUNCT_QUESTION && punct != FEMU_RTDB_RULES_PUNCT_DOT) ||
           punct == FEMU_RTDB_RULES_PUNCT_BIT_NOT || punct == FEMU_RTDB_RULES_PUNCT_AT;
  return punct != FEMU_RTDB_RULES_PUNCT_USHR && punct != FEMU_RTDB_RULES_PUNCT_EQ && punct != FEMU_RTDB_RULES_PUNCT_NE &&
         punct != FEMU_RTDB_RULES_PUNCT_SHL && punct != FEMU_RTDB_RULES_PUNCT_SHR;
}

#endif
