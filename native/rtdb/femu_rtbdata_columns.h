#ifndef FEMU_RTBDATA_COLUMNS_H
#define FEMU_RTBDATA_COLUMNS_H

#include "femu_rtdb_json.h"
#include "femu_rtdb_query.h"

/* Only the child order takes a path after the leading letter. */
static inline bool rtbdata_script_order(char first, char next, _out femu_rtdb_order_t *order)
  _ensures(return == (first == 99 || (next == 0 && (first == 112 || first == 107 || first == 118))))
  _ensures(*order == (first == 99 ? FEMU_RTDB_ORDER_CHILD : (first == 107 ? FEMU_RTDB_ORDER_KEY :
                       (first == 118 ? FEMU_RTDB_ORDER_VALUE : FEMU_RTDB_ORDER_PRIORITY))))
{
  if (first == 'c') {
    *order = FEMU_RTDB_ORDER_CHILD;
    return true;
  }
  if (first == 'k') *order = FEMU_RTDB_ORDER_KEY;
  else if (first == 'v') *order = FEMU_RTDB_ORDER_VALUE;
  else *order = FEMU_RTDB_ORDER_PRIORITY;
  return next == 0 && (first == 'p' || first == 'k' || first == 'v');
}

typedef enum {
  RTB_BOUND_BAD,
  RTB_BOUND_EMPTY,
  RTB_BOUND_START_AT,
  RTB_BOUND_START_AFTER,
  RTB_BOUND_EQUAL,
  RTB_BOUND_END_AT,
  RTB_BOUND_END_BEFORE
} rtbdata_endpoint_t;

/* The same 'a' denotes two endpoints. Only a start accepts 'x' and 'e', and only an end accepts 'b'. */
static inline rtbdata_endpoint_t rtbdata_script_endpoint(bool start, char op, char next, char key, char tail)
  _ensures(return == (op == 45 && next == 0 && key == 45 && tail == 0 ? RTB_BOUND_EMPTY :
                      (next != 58 || (key != 61 && (key != 45 || tail != 0)) ? RTB_BOUND_BAD :
                       (start ? (op == 97 ? RTB_BOUND_START_AT :
                                 (op == 120 ? RTB_BOUND_START_AFTER : (op == 101 ? RTB_BOUND_EQUAL : RTB_BOUND_BAD))) :
                                (op == 97 ? RTB_BOUND_END_AT : (op == 98 ? RTB_BOUND_END_BEFORE : RTB_BOUND_BAD))))))
{
  bool unnamed = key == '-' && tail == 0;
  if (op == '-' && next == 0 && unnamed) return RTB_BOUND_EMPTY;
  if (next != ':' || (!unnamed && key != '=')) return RTB_BOUND_BAD;
  if (start) {
    if (op == 'a') return RTB_BOUND_START_AT;
    if (op == 'x') return RTB_BOUND_START_AFTER;
    if (op == 'e') return RTB_BOUND_EQUAL;
  } else {
    if (op == 'a') return RTB_BOUND_END_AT;
    if (op == 'b') return RTB_BOUND_END_BEFORE;
  }
  return RTB_BOUND_BAD;
}

/* The first half of a reverse traversal pairs with the second half, excluding the middle of an odd-length list. */
static inline size_t rtbdata_script_reverse(size_t index, size_t count)
  _requires(index < count / 2)
  _ensures(index < return && return < count && (_specint)return + index + 1 == count)
{
  return count - 1U - index;
}

static inline bool rtbdata_script_window(char limit, char order, _out bool *reverse)
  _ensures(*reverse == (order == 114))
  _ensures(return == ((limit == 45 || limit == 102 || limit == 108) && (order == 113 || order == 114)))
{
  *reverse = order == 'r';
  return (limit == '-' || limit == 'f' || limit == 'l') && (order == 'q' || order == 'r');
}

/* Reject a missing or malformed data column before selecting a reader. D consumes the raw bit string. */
static inline bool rtbdata_script_json_command(char op, char next, size_t n, bool decoded)
  _ensures(return == (next == 0 && (op == 68 || decoded) &&
                     ((op == 82 && n == 3) || (op == 66 && n == 4) ||
                      (n == 2 && (op == 80 || op == 68 || op == 89 || op == 77 || op == 88 || op == 84)))))
{
  if (next != 0 || (op != 'D' && !decoded)) return false;
  if (op == 'R') return n == 3U;
  if (op == 'B') return n == 4U;
  return n == 2U && (op == 'P' || op == 'D' || op == 'Y' || op == 'M' || op == 'X' || op == 'T');
}

/* Only flags present in the reference response are emitted. The two tabs are part of the transcript. */
static inline void rtbdata_script_flags(char mode, bool replaced, bool irregular, bool mixed, bool iat, _array char *flags)
  _requires(flags._length == 6)
  _ensures(flags._length == 6 && flags[0] == 9 && flags[5] == 9)
  _ensures(flags[1] == (mode == 102 || mode == 70 || mode == 114 || mode == 97 || mode == 110 ? (replaced ? 49 : 48) : 45))
  _ensures(flags[2] == (mode == 110 ? (irregular ? 49 : 48) : 45))
  _ensures(flags[3] == (mode == 110 ? (mixed ? 49 : 48) : 45))
  _ensures(flags[4] == (mode == 99 ? (iat ? 49 : 48) : 45))
{
  bool show = mode == 'f' || mode == 'F' || mode == 'r' || mode == 'a' || mode == 'n';
  flags[0] = '\t';
  flags[1] = show ? (replaced ? '1' : '0') : '-';
  flags[2] = mode == 'n' ? (irregular ? '1' : '0') : '-';
  flags[3] = mode == 'n' ? (mixed ? '1' : '0') : '-';
  flags[4] = mode == 'c' ? (iat ? '1' : '0') : '-';
  flags[5] = '\t';
}

static inline femu_rtdb_body_method_t rtbdata_script_method(char method)
  _ensures(return == (method == 111 ? FEMU_RTDB_BODY_POST : (method == 97 ? FEMU_RTDB_BODY_PATCH : FEMU_RTDB_BODY_PUT)))
{
  if (method == 'o') return FEMU_RTDB_BODY_POST;
  if (method == 'a') return FEMU_RTDB_BODY_PATCH;
  return FEMU_RTDB_BODY_PUT;
}

#endif
