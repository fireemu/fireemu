#ifndef FEMU_RTDB_RULES_NAME_SCAN_H
#define FEMU_RTDB_RULES_NAME_SCAN_H

#include "femu_rtdb_rules.h"

/* Exact byte-sequence specifications. Only the order names may share a suffix. Case distinguishes a variable from a query property. */
_include_pulse(RtdbRulesBuiltin,
  module S = FStar.Seq
  let byte (s:S.seq FStar.UInt8.t) (i:nat) : int =
    if i < S.length s then FStar.UInt8.v (S.index s i) else (-1)
  let ordering (s:S.seq FStar.UInt8.t) (upper:int) : int =
    if S.length s < 7 || byte s 0 <> (if upper = 1 then 79 else 111) || byte s 1 <> 114 || byte s 2 <> 100 ||
       byte s 3 <> 101 || byte s 4 <> 114 || byte s 5 <> 66 || byte s 6 <> 121 then 0
    else if S.length s = 7 then (if upper = 1 then 0 else 1)
    else if S.length s = 10 && byte s 7 = 75 && byte s 8 = 101 && byte s 9 = 121 then (if upper = 1 then 8 else 3)
    else if S.length s = 12 && byte s 7 = 86 && byte s 8 = 97 && byte s 9 = 108 && byte s 10 = 117 && byte s 11 = 101 then (if upper = 1 then 9 else 4)
    else if S.length s = 15 && byte s 7 = 80 && byte s 8 = 114 && byte s 9 = 105 && byte s 10 = 111 && byte s 11 = 114 && byte s 12 = 105 && byte s 13 = 116 && byte s 14 = 121 then (if upper = 1 then 10 else 5)
    else if upper = 0 && S.length s = 12 && byte s 7 = 67 && byte s 8 = 104 && byte s 9 = 105 && byte s 10 = 108 && byte s 11 = 100 then 2
    else 0
  let limit (s:S.seq FStar.UInt8.t) : int =
    if S.length s = 12 && byte s 0 = 108 && byte s 1 = 105 && byte s 2 = 109 && byte s 3 = 105 && byte s 4 = 116 && byte s 5 = 84 && byte s 6 = 111 && byte s 7 = 70 && byte s 8 = 105 && byte s 9 = 114 && byte s 10 = 115 && byte s 11 = 116 then 6 else
    if S.length s = 11 && byte s 0 = 108 && byte s 1 = 105 && byte s 2 = 109 && byte s 3 = 105 && byte s 4 = 116 && byte s 5 = 84 && byte s 6 = 111 && byte s 7 = 76 && byte s 8 = 97 && byte s 9 = 115 && byte s 10 = 116 then 7 else
    0
  let bound (s:S.seq FStar.UInt8.t) : int =
    if S.length s = 7 && byte s 0 = 115 && byte s 1 = 116 && byte s 2 = 97 && byte s 3 = 114 && byte s 4 = 116 && byte s 5 = 65 && byte s 6 = 116 then 8 else
    if S.length s = 5 && byte s 0 = 101 && byte s 1 = 110 && byte s 2 = 100 && byte s 3 = 65 && byte s 4 = 116 then 9 else
    if S.length s = 9 && byte s 0 = 101 && byte s 1 = 110 && byte s 2 = 100 && byte s 3 = 66 && byte s 4 = 101 && byte s 5 = 102 && byte s 6 = 111 && byte s 7 = 114 && byte s 8 = 101 then 10 else
    if S.length s = 7 && byte s 0 = 101 && byte s 1 = 113 && byte s 2 = 117 && byte s 3 = 97 && byte s 4 = 108 && byte s 5 = 84 && byte s 6 = 111 then 11 else
    0
  let variable (s:S.seq FStar.UInt8.t) : int =
    if S.length s = 4 && byte s 0 = 97 && byte s 1 = 117 && byte s 2 = 116 && byte s 3 = 104 then 1 else
    if S.length s = 3 && byte s 0 = 110 && byte s 1 = 111 && byte s 2 = 119 then 2 else
    if S.length s = 4 && byte s 0 = 114 && byte s 1 = 111 && byte s 2 = 111 && byte s 3 = 116 then 3 else
    if S.length s = 4 && byte s 0 = 100 && byte s 1 = 97 && byte s 2 = 116 && byte s 3 = 97 then 4 else
    if S.length s = 7 && byte s 0 = 110 && byte s 1 = 101 && byte s 2 = 119 && byte s 3 = 68 && byte s 4 = 97 && byte s 5 = 116 && byte s 6 = 97 then 5 else
    if S.length s = 5 && byte s 0 = 113 && byte s 1 = 117 && byte s 2 = 101 && byte s 3 = 114 && byte s 4 = 121 then 6 else
    if S.length s = 4 && byte s 0 = 104 && byte s 1 = 116 && byte s 2 = 116 && byte s 3 = 112 then 7 else
    ordering s 1
  let query (s:S.seq FStar.UInt8.t) : int =
    if S.length s = 14 && byte s 0 = 105 && byte s 1 = 115 && byte s 2 = 79 && byte s 3 = 114 && byte s 4 = 100 && byte s 5 = 101 && byte s 6 = 114 && byte s 7 = 66 && byte s 8 = 121 && byte s 9 = 67 && byte s 10 = 104 && byte s 11 = 105 && byte s 12 = 108 && byte s 13 = 100 then 12 else
    if byte s 0 = 111 then ordering s 0 else if byte s 0 = 108 then limit s else bound s
);

#define FEMU_RTDB_VAR_AUTH 1U
#define FEMU_RTDB_VAR_NOW 2U
#define FEMU_RTDB_VAR_ROOT 3U
#define FEMU_RTDB_VAR_DATA 4U
#define FEMU_RTDB_VAR_NEW_DATA 5U
#define FEMU_RTDB_VAR_QUERY 6U
#define FEMU_RTDB_VAR_HTTP 7U
#define FEMU_RTDB_VAR_ORDER_BY_KEY 8U
#define FEMU_RTDB_VAR_ORDER_BY_VALUE 9U
#define FEMU_RTDB_VAR_ORDER_BY_PRIORITY 10U
#define FEMU_RTDB_QNAME_ORDER_BY 1U
#define FEMU_RTDB_QNAME_ORDER_BY_CHILD 2U
#define FEMU_RTDB_QNAME_ORDER_BY_KEY 3U
#define FEMU_RTDB_QNAME_ORDER_BY_VALUE 4U
#define FEMU_RTDB_QNAME_ORDER_BY_PRIORITY 5U
#define FEMU_RTDB_QNAME_LIMIT_TO_FIRST 6U
#define FEMU_RTDB_QNAME_LIMIT_TO_LAST 7U
#define FEMU_RTDB_QNAME_START_AT 8U
#define FEMU_RTDB_QNAME_END_AT 9U
#define FEMU_RTDB_QNAME_END_BEFORE 10U
#define FEMU_RTDB_QNAME_EQUAL_TO 11U
#define FEMU_RTDB_QNAME_IS_ORDER_BY_CHILD 12U

static inline uint8_t femu_rtdb_rules_order_name(_array const uint8_t *s, size_t len, bool upper)
  _requires(s._length == len)
  _ensures((_specint)return == (_specint)_inline_pulse(RtdbRulesBuiltin.ordering (reveal val_s) (if $(upper) then 1 else 0)))
{
  if (len < 7U || s[0] != (upper ? 'O' : 'o') || s[1] != 'r' || s[2] != 'd' || s[3] != 'e' || s[4] != 'r' || s[5] != 'B' || s[6] != 'y') return 0U;
  if (len == 7U) return upper ? 0U : FEMU_RTDB_QNAME_ORDER_BY;
  if (len == 10U && s[7] == 'K' && s[8] == 'e' && s[9] == 'y') return upper ? FEMU_RTDB_VAR_ORDER_BY_KEY : FEMU_RTDB_QNAME_ORDER_BY_KEY;
  if (len == 12U && s[7] == 'V' && s[8] == 'a' && s[9] == 'l' && s[10] == 'u' && s[11] == 'e') return upper ? FEMU_RTDB_VAR_ORDER_BY_VALUE : FEMU_RTDB_QNAME_ORDER_BY_VALUE;
  if (len == 15U && s[7] == 'P' && s[8] == 'r' && s[9] == 'i' && s[10] == 'o' && s[11] == 'r' && s[12] == 'i' && s[13] == 't' && s[14] == 'y')
    return upper ? FEMU_RTDB_VAR_ORDER_BY_PRIORITY : FEMU_RTDB_QNAME_ORDER_BY_PRIORITY;
  if (!upper && len == 12U && s[7] == 'C' && s[8] == 'h' && s[9] == 'i' && s[10] == 'l' && s[11] == 'd') return FEMU_RTDB_QNAME_ORDER_BY_CHILD;
  return 0U;
}

static inline uint8_t femu_rtdb_rules_limit_name(_array const uint8_t *s, size_t len)
  _requires(s._length == len)
  _ensures((_specint)return == (_specint)_inline_pulse(RtdbRulesBuiltin.limit (reveal val_s)))
{
  if (len == 12U && s[0] == 'l' && s[1] == 'i' && s[2] == 'm' && s[3] == 'i' && s[4] == 't' && s[5] == 'T' && s[6] == 'o' && s[7] == 'F' && s[8] == 'i' && s[9] == 'r' && s[10] == 's' && s[11] == 't') return FEMU_RTDB_QNAME_LIMIT_TO_FIRST;
  if (len == 11U && s[0] == 'l' && s[1] == 'i' && s[2] == 'm' && s[3] == 'i' && s[4] == 't' && s[5] == 'T' && s[6] == 'o' && s[7] == 'L' && s[8] == 'a' && s[9] == 's' && s[10] == 't') return FEMU_RTDB_QNAME_LIMIT_TO_LAST;
  return 0U;
}

static inline uint8_t femu_rtdb_rules_bound_name(_array const uint8_t *s, size_t len)
  _requires(s._length == len)
  _ensures((_specint)return == (_specint)_inline_pulse(RtdbRulesBuiltin.bound (reveal val_s)))
{
  if (len == 7U && s[0] == 's' && s[1] == 't' && s[2] == 'a' && s[3] == 'r' && s[4] == 't' && s[5] == 'A' && s[6] == 't') return FEMU_RTDB_QNAME_START_AT;
  if (len == 5U && s[0] == 'e' && s[1] == 'n' && s[2] == 'd' && s[3] == 'A' && s[4] == 't') return FEMU_RTDB_QNAME_END_AT;
  if (len == 9U && s[0] == 'e' && s[1] == 'n' && s[2] == 'd' && s[3] == 'B' && s[4] == 'e' && s[5] == 'f' && s[6] == 'o' && s[7] == 'r' && s[8] == 'e') return FEMU_RTDB_QNAME_END_BEFORE;
  if (len == 7U && s[0] == 'e' && s[1] == 'q' && s[2] == 'u' && s[3] == 'a' && s[4] == 'l' && s[5] == 'T' && s[6] == 'o') return FEMU_RTDB_QNAME_EQUAL_TO;
  return 0U;
}

static inline uint8_t femu_rtdb_rules_variable_name(_array const uint8_t *s, size_t len)
  _requires(s._length == len)
  _ensures((_specint)return == (_specint)_inline_pulse(RtdbRulesBuiltin.variable (reveal val_s)))
{
  if (len == 4U && s[0] == 'a' && s[1] == 'u' && s[2] == 't' && s[3] == 'h') return FEMU_RTDB_VAR_AUTH;
  if (len == 3U && s[0] == 'n' && s[1] == 'o' && s[2] == 'w') return FEMU_RTDB_VAR_NOW;
  if (len == 4U && s[0] == 'r' && s[1] == 'o' && s[2] == 'o' && s[3] == 't') return FEMU_RTDB_VAR_ROOT;
  if (len == 4U && s[0] == 'd' && s[1] == 'a' && s[2] == 't' && s[3] == 'a') return FEMU_RTDB_VAR_DATA;
  if (len == 7U && s[0] == 'n' && s[1] == 'e' && s[2] == 'w' && s[3] == 'D' && s[4] == 'a' && s[5] == 't' && s[6] == 'a') return FEMU_RTDB_VAR_NEW_DATA;
  if (len == 5U && s[0] == 'q' && s[1] == 'u' && s[2] == 'e' && s[3] == 'r' && s[4] == 'y') return FEMU_RTDB_VAR_QUERY;
  if (len == 4U && s[0] == 'h' && s[1] == 't' && s[2] == 't' && s[3] == 'p') return FEMU_RTDB_VAR_HTTP;
  return femu_rtdb_rules_order_name(s, len, true);
}

static inline uint8_t femu_rtdb_rules_query_name(_array const uint8_t *s, size_t len)
  _requires(s._length == len)
  _ensures((_specint)return == (_specint)_inline_pulse(RtdbRulesBuiltin.query (reveal val_s)))
{
  if (len == 14U && s[0] == 'i' && s[1] == 's' && s[2] == 'O' && s[3] == 'r' && s[4] == 'd' && s[5] == 'e' && s[6] == 'r' && s[7] == 'B' && s[8] == 'y' && s[9] == 'C' && s[10] == 'h' && s[11] == 'i' && s[12] == 'l' && s[13] == 'd') return FEMU_RTDB_QNAME_IS_ORDER_BY_CHILD;
  if (len > 0U && s[0] == 'o') return femu_rtdb_rules_order_name(s, len, false);
  if (len > 0U && s[0] == 'l') return femu_rtdb_rules_limit_name(s, len);
  return femu_rtdb_rules_bound_name(s, len);
}

/* The checker rejects newData on reads even if it would otherwise accept a wildcard. */
static inline uint16_t femu_rtdb_rules_variable_type(uint8_t variable, bool read_rule)
  _ensures(return == (variable == 1 ? 55 : variable == 2 ? 2 : variable == 3 || variable == 4 || (variable == 5 && !read_rule) ? 128 :
                      variable == 6 ? 512 : variable == 7 ? 1024 : variable >= 8 && variable <= 10 ? 2048 : 0))
{
  if (variable == FEMU_RTDB_VAR_AUTH) return FEMU_RTDB_RULES_T_STR | FEMU_RTDB_RULES_T_NUM | FEMU_RTDB_RULES_T_BOOL | FEMU_RTDB_RULES_T_JSON | FEMU_RTDB_RULES_T_EMPTY_OBJECT;
  if (variable == FEMU_RTDB_VAR_NOW) return FEMU_RTDB_RULES_T_NUM;
  if (variable == FEMU_RTDB_VAR_ROOT || variable == FEMU_RTDB_VAR_DATA || (!read_rule && variable == FEMU_RTDB_VAR_NEW_DATA)) return FEMU_RTDB_RULES_T_DATA;
  if (variable == FEMU_RTDB_VAR_QUERY) return FEMU_RTDB_RULES_T_QUERY;
  if (variable == FEMU_RTDB_VAR_HTTP) return FEMU_RTDB_RULES_T_HTTP;
  if (variable == FEMU_RTDB_VAR_ORDER_BY_KEY || variable == FEMU_RTDB_VAR_ORDER_BY_VALUE || variable == FEMU_RTDB_VAR_ORDER_BY_PRIORITY) return FEMU_RTDB_RULES_T_ORDER_BY;
  return 0U;
}

/* Zero denotes a member without a value type, including the sole method isOrderByChild. */
static inline uint16_t femu_rtdb_rules_query_type(uint8_t member)
  _ensures(return == (member == 1 || member == 2 ? 2048 : 3 <= member && member <= 5 ? 4 :
                      member == 6 || member == 7 ? 2 : 8 <= member && member <= 11 ? 79 : 0))
{
  if (member == FEMU_RTDB_QNAME_ORDER_BY || member == FEMU_RTDB_QNAME_ORDER_BY_CHILD) return FEMU_RTDB_RULES_T_ORDER_BY;
  if (member == FEMU_RTDB_QNAME_ORDER_BY_KEY || member == FEMU_RTDB_QNAME_ORDER_BY_VALUE || member == FEMU_RTDB_QNAME_ORDER_BY_PRIORITY) return FEMU_RTDB_RULES_T_BOOL;
  if (member == FEMU_RTDB_QNAME_LIMIT_TO_FIRST || member == FEMU_RTDB_QNAME_LIMIT_TO_LAST) return FEMU_RTDB_RULES_T_NUM;
  if (member == FEMU_RTDB_QNAME_START_AT || member == FEMU_RTDB_QNAME_END_AT || member == FEMU_RTDB_QNAME_END_BEFORE || member == FEMU_RTDB_QNAME_EQUAL_TO)
    return FEMU_RTDB_RULES_T_STR | FEMU_RTDB_RULES_T_NUM | FEMU_RTDB_RULES_T_BOOL | FEMU_RTDB_RULES_T_SENTINEL | FEMU_RTDB_RULES_T_NULL;
  return 0U;
}

#endif
