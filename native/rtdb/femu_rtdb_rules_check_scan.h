#ifndef FEMU_RTDB_RULES_CHECK_SCAN_H
#define FEMU_RTDB_RULES_CHECK_SCAN_H

#include "femu_rtdb_rules.h"

/* A member access uses the first applicable receiver. Snapshot methods require an exact type. JSON takes precedence over strings even for a union such as auth. */
static inline uint16_t femu_rtdb_check_receiver(uint16_t values, uint32_t methods)
  _ensures(return == ((values & 16) != 0 ? 16 : values == 128 && methods == 0 ? 128 :
                      (values & 1) != 0 ? 1 : (values & 512) != 0 ? 512 : (values & 1024) != 0 ? 1024 : 0))
{
  if ((values & FEMU_RTDB_RULES_T_JSON) != 0U) return FEMU_RTDB_RULES_T_JSON;
  if (values == FEMU_RTDB_RULES_T_DATA && methods == 0U) return FEMU_RTDB_RULES_T_DATA;
  if ((values & FEMU_RTDB_RULES_T_STR) != 0U) return FEMU_RTDB_RULES_T_STR;
  if ((values & FEMU_RTDB_RULES_T_QUERY) != 0U) return FEMU_RTDB_RULES_T_QUERY;
  if ((values & FEMU_RTDB_RULES_T_HTTP) != 0U) return FEMU_RTDB_RULES_T_HTTP;
  return 0U;
}

static inline uint16_t femu_rtdb_check_literal_type(uint8_t kind)
  _ensures(return == (kind == 0 ? 4 : kind == 1 ? 2 : kind == 2 || kind == 3 ? 1 : kind == 4 ? 8 : kind == 5 ? 2048 : kind == 6 ? 256 : 0))
{
  if (kind == FEMU_RTDB_RULES_EXPR_BOOL) return FEMU_RTDB_RULES_T_BOOL;
  if (kind == FEMU_RTDB_RULES_EXPR_NUMBER) return FEMU_RTDB_RULES_T_NUM;
  if (kind == FEMU_RTDB_RULES_EXPR_STR || kind == FEMU_RTDB_RULES_EXPR_UNITS) return FEMU_RTDB_RULES_T_STR;
  if (kind == FEMU_RTDB_RULES_EXPR_NULL) return FEMU_RTDB_RULES_T_NULL;
  if (kind == FEMU_RTDB_RULES_EXPR_ORDERING) return FEMU_RTDB_RULES_T_ORDER_BY;
  if (kind == FEMU_RTDB_RULES_EXPR_REGEX) return FEMU_RTDB_RULES_T_REGEX;
  return 0U;
}

#define FEMU_RTDB_CHECK_OK 0U
#define FEMU_RTDB_CHECK_LEFT 1U
#define FEMU_RTDB_CHECK_RIGHT 2U

/* Refuse the receiver before diagnosing a key of the wrong type. */
static inline uint8_t femu_rtdb_check_index_error(uint16_t target, uint16_t key)
  _ensures(return == ((target & 16) == 0 ? 1 : (key & 3) == 0 ? 2 : 0))
{
  if ((target & FEMU_RTDB_RULES_T_JSON) == 0U) return FEMU_RTDB_CHECK_LEFT;
  if ((key & (FEMU_RTDB_RULES_T_STR | FEMU_RTDB_RULES_T_NUM)) == 0U) return FEMU_RTDB_CHECK_RIGHT;
  return FEMU_RTDB_CHECK_OK;
}

/* Ordering equality has separate path-literal checking. Inequality simply admits orderings among its operand types. */
static inline bool femu_rtdb_check_order_equality(uint8_t op, bool left, bool right)
  _ensures(return == (op == 5 && (left || right)))
{
  return op == FEMU_RTDB_RULES_OP_EQ && (left || right);
}

#define FEMU_RTDB_ORDER_INVALID 0U
#define FEMU_RTDB_ORDER_READY 1U
#define FEMU_RTDB_ORDER_PATH 2U

static inline uint8_t femu_rtdb_check_order_operand(bool ordering, uint8_t kind)
  _ensures(return == (ordering || kind == 4 ? 1 : kind == 2 ? 2 : 0))
{
  if (ordering || kind == FEMU_RTDB_RULES_EXPR_NULL) return FEMU_RTDB_ORDER_READY;
  return kind == FEMU_RTDB_RULES_EXPR_STR ? FEMU_RTDB_ORDER_PATH : FEMU_RTDB_ORDER_INVALID;
}

/* Character offset to report for a non-method call. */
static inline uint32_t femu_rtdb_check_call_offset(uint8_t kind, uint32_t call, uint32_t callee)
  _ensures(return == (kind == 9 ? call : callee))
{
  return kind == FEMU_RTDB_RULES_EXPR_MEMBER ? call : callee;
}

/* The numeric, comparable, equality and boolean operand sets. No unsupported operator is admitted. */
static inline uint16_t femu_rtdb_check_binary_mask(uint8_t op)
  _ensures(return == (op == 0 ? 3 : op <= 4 ? 2 : op == 5 ? 15 : op == 6 ? 2063 : op <= 10 ? 3 : op <= 12 ? 4 : 0))
{
  if (op == FEMU_RTDB_RULES_OP_ADD) return FEMU_RTDB_RULES_T_NUM | FEMU_RTDB_RULES_T_STR;
  if (op <= FEMU_RTDB_RULES_OP_REM) return FEMU_RTDB_RULES_T_NUM;
  if (op == FEMU_RTDB_RULES_OP_EQ) return FEMU_RTDB_RULES_T_NUM | FEMU_RTDB_RULES_T_STR | FEMU_RTDB_RULES_T_BOOL | FEMU_RTDB_RULES_T_NULL;
  if (op == FEMU_RTDB_RULES_OP_NE) return FEMU_RTDB_RULES_T_NUM | FEMU_RTDB_RULES_T_STR | FEMU_RTDB_RULES_T_BOOL | FEMU_RTDB_RULES_T_NULL | FEMU_RTDB_RULES_T_ORDER_BY;
  if (op <= FEMU_RTDB_RULES_OP_GE) return FEMU_RTDB_RULES_T_NUM | FEMU_RTDB_RULES_T_STR;
  if (op <= FEMU_RTDB_RULES_OP_OR) return FEMU_RTDB_RULES_T_BOOL;
  return 0U;
}

/* Boolean operators require singleton booleans. Other operators only require a nonempty intersection. */
static inline uint8_t binary_operand(uint16_t allowed, uint16_t left, uint32_t left_methods, uint16_t right, uint32_t right_methods)
  _ensures(allowed == 4 ==> return == (left != 4 || left_methods != 0 ? 1 : right != 4 || right_methods != 0 ? 2 : 0))
  _ensures(allowed != 4 ==> return == ((left & allowed) == 0 ? 1 : (right & allowed) == 0 ? 2 : 0))
{
  if (allowed == FEMU_RTDB_RULES_T_BOOL) {
    if (left != FEMU_RTDB_RULES_T_BOOL || left_methods != 0U) return FEMU_RTDB_CHECK_LEFT;
    if (right != FEMU_RTDB_RULES_T_BOOL || right_methods != 0U) return FEMU_RTDB_CHECK_RIGHT;
  } else {
    if ((left & allowed) == 0U) return FEMU_RTDB_CHECK_LEFT;
    if ((right & allowed) == 0U) return FEMU_RTDB_CHECK_RIGHT;
  }
  return FEMU_RTDB_CHECK_OK;
}

static inline uint16_t femu_rtdb_check_binary_type(uint8_t op, bool left_string, bool right_string)
  _ensures(return == (op == 0 ? (left_string || right_string ? 1 : 3) : op <= 4 ? 2 : op <= 12 ? 4 : 0))
{
  if (op == FEMU_RTDB_RULES_OP_ADD) {
    if (left_string || right_string) return FEMU_RTDB_RULES_T_STR;
    return FEMU_RTDB_RULES_T_STR | FEMU_RTDB_RULES_T_NUM;
  }
  if (op <= FEMU_RTDB_RULES_OP_REM) return FEMU_RTDB_RULES_T_NUM;
  return op <= FEMU_RTDB_RULES_OP_OR ? FEMU_RTDB_RULES_T_BOOL : 0U;
}

#define FEMU_RTDB_CHECK_NO_ARGS 0U
#define FEMU_RTDB_CHECK_ONE_STRING 1U
#define FEMU_RTDB_CHECK_REPLACE 2U
#define FEMU_RTDB_CHECK_CHILDREN 3U
#define FEMU_RTDB_CHECK_ENCODE 4U
#define FEMU_RTDB_CHECK_REGEX 5U

/* The first three classes use their tag as the argument count. The other classes have their own diagnostics. */
static inline uint8_t femu_rtdb_check_arguments(uint32_t method)
  _ensures(return == (method == 2 || method == 4 || (method >= 11 && method <= 13) || method == 18 ? 1 :
                      method == 5 ? 3 : method == 14 ? 2 : method == 19 ? 4 : method == 0 || method == 17 || method >= 20 ? 5 : 0))
{
  if (method == FEMU_RTDB_RULES_M_CHILD || method == FEMU_RTDB_RULES_M_HAS_CHILD ||
      (method >= FEMU_RTDB_RULES_M_CONTAINS && method <= FEMU_RTDB_RULES_M_ENDS_WITH) ||
      method == FEMU_RTDB_RULES_M_IS_ORDER_BY_CHILD) return FEMU_RTDB_CHECK_ONE_STRING;
  if (method == FEMU_RTDB_RULES_M_HAS_CHILDREN) return FEMU_RTDB_CHECK_CHILDREN;
  if (method == FEMU_RTDB_RULES_M_REPLACE) return FEMU_RTDB_CHECK_REPLACE;
  if (method == FEMU_RTDB_RULES_M_ENCODE_URL) return FEMU_RTDB_CHECK_ENCODE;
  if (method == FEMU_RTDB_RULES_M_NONE || method == FEMU_RTDB_RULES_M_MATCHES || method >= FEMU_RTDB_RULES_M_COUNT) return FEMU_RTDB_CHECK_REGEX;
  return FEMU_RTDB_CHECK_NO_ARGS;
}

static inline uint16_t femu_rtdb_check_method_type(uint32_t method)
  _ensures(return == (method == 1 ? 79 : method == 2 || method == 3 ? 128 : method == 7 ? 11 :
                      (method >= 14 && method <= 16) || method == 19 ? 1 : 4))
{
  if (method == FEMU_RTDB_RULES_M_VAL) return FEMU_RTDB_RULES_T_STR | FEMU_RTDB_RULES_T_NUM | FEMU_RTDB_RULES_T_BOOL | FEMU_RTDB_RULES_T_SENTINEL | FEMU_RTDB_RULES_T_NULL;
  if (method == FEMU_RTDB_RULES_M_CHILD || method == FEMU_RTDB_RULES_M_PARENT) return FEMU_RTDB_RULES_T_DATA;
  if (method == FEMU_RTDB_RULES_M_GET_PRIORITY) return FEMU_RTDB_RULES_T_STR | FEMU_RTDB_RULES_T_NUM | FEMU_RTDB_RULES_T_NULL;
  if ((method >= FEMU_RTDB_RULES_M_REPLACE && method <= FEMU_RTDB_RULES_M_TO_UPPER_CASE) || method == FEMU_RTDB_RULES_M_ENCODE_URL) return FEMU_RTDB_RULES_T_STR;
  return FEMU_RTDB_RULES_T_BOOL;
}

/* A null result admits the argument count. Otherwise print the expected count in the reference wording. */
static inline const char *call_arity(uint32_t count, uint32_t expected)
  _ensures((return == NULL) == (count == expected))
  _ensures((count != expected && expected == 0) ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (110y :: 111y :: 32y :: 97y :: 114y :: 103y :: 117y :: 109y :: 101y :: 110y :: 116y :: 115y :: 0y :: []))))
  _ensures((count != expected && expected == 1) ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (49y :: 32y :: 97y :: 114y :: 103y :: 117y :: 109y :: 101y :: 110y :: 116y :: 0y :: []))))
  _ensures((count != expected && expected >= 2) ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (116y :: 119y :: 111y :: 32y :: 97y :: 114y :: 103y :: 117y :: 109y :: 101y :: 110y :: 116y :: 115y :: 0y :: []))))
{
  if (count == expected) return NULL;
  if (expected == 0U) return "no arguments";
  if (expected == 1U) return "1 argument";
  return "two arguments";
}

#endif
