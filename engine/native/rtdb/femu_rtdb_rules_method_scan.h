#ifndef FEMU_RTDB_RULES_METHOD_SCAN_H
#define FEMU_RTDB_RULES_METHOD_SCAN_H
/* The methods of the rules language by name (femu_rtdb_rules_check.c and femu_rtdb_rules_eval.c), proved with
 * C-with-PAL. */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "femu_rtdb_rules.h"
#include "pal.h"

/* `is_x s` is 1 when the bytes `s` spell the method's name; `snapshot` and `text` number the methods of a snapshot
 * (`val` to `isBoolean`) and of a string (`contains` to `matches`), `method` all of them, as
 * femu_rtdb_rules_method_t does, 0 for any other name. */
_include_pulse(RtdbRulesMethods,
  module S = FStar.Seq
  let at (s: S.seq FStar.UInt8.t) (i: nat) : int = if i < S.length s then FStar.UInt8.v (S.index s i) else (-1)
  let is_val (s: S.seq FStar.UInt8.t) : int =
    if S.length s = 3 && at s 0 = 118 && at s 1 = 97 && at s 2 = 108 then 1 else 0
  let is_child (s: S.seq FStar.UInt8.t) : int =
    if S.length s = 5 && at s 0 = 99 && at s 1 = 104 && at s 2 = 105 && at s 3 = 108 && at s 4 = 100 then 1 else 0
  let is_parent (s: S.seq FStar.UInt8.t) : int =
    if S.length s = 6 && at s 0 = 112 && at s 1 = 97 && at s 2 = 114 && at s 3 = 101 && at s 4 = 110 && at s 5 = 116 then 1 else 0
  let is_has_child (s: S.seq FStar.UInt8.t) : int =
    if S.length s = 8 && at s 0 = 104 && at s 1 = 97 && at s 2 = 115 && at s 3 = 67 && at s 4 = 104 && at s 5 = 105 && at s 6 = 108 && at s 7 = 100 then 1 else 0
  let is_has_children (s: S.seq FStar.UInt8.t) : int =
    if S.length s = 11 && at s 0 = 104 && at s 1 = 97 && at s 2 = 115 && at s 3 = 67 && at s 4 = 104 && at s 5 = 105 && at s 6 = 108 && at s 7 = 100 && at s 8 = 114 && at s 9 = 101 && at s 10 = 110 then 1 else 0
  let is_exists (s: S.seq FStar.UInt8.t) : int =
    if S.length s = 6 && at s 0 = 101 && at s 1 = 120 && at s 2 = 105 && at s 3 = 115 && at s 4 = 116 && at s 5 = 115 then 1 else 0
  let is_get_priority (s: S.seq FStar.UInt8.t) : int =
    if S.length s = 11 && at s 0 = 103 && at s 1 = 101 && at s 2 = 116 && at s 3 = 80 && at s 4 = 114 && at s 5 = 105 && at s 6 = 111 && at s 7 = 114 && at s 8 = 105 && at s 9 = 116 && at s 10 = 121 then 1 else 0
  let is_is_number (s: S.seq FStar.UInt8.t) : int =
    if S.length s = 8 && at s 0 = 105 && at s 1 = 115 && at s 2 = 78 && at s 3 = 117 && at s 4 = 109 && at s 5 = 98 && at s 6 = 101 && at s 7 = 114 then 1 else 0
  let is_is_string (s: S.seq FStar.UInt8.t) : int =
    if S.length s = 8 && at s 0 = 105 && at s 1 = 115 && at s 2 = 83 && at s 3 = 116 && at s 4 = 114 && at s 5 = 105 && at s 6 = 110 && at s 7 = 103 then 1 else 0
  let is_is_boolean (s: S.seq FStar.UInt8.t) : int =
    if S.length s = 9 && at s 0 = 105 && at s 1 = 115 && at s 2 = 66 && at s 3 = 111 && at s 4 = 111 && at s 5 = 108 && at s 6 = 101 && at s 7 = 97 && at s 8 = 110 then 1 else 0
  let is_contains (s: S.seq FStar.UInt8.t) : int =
    if S.length s = 8 && at s 0 = 99 && at s 1 = 111 && at s 2 = 110 && at s 3 = 116 && at s 4 = 97 && at s 5 = 105 && at s 6 = 110 && at s 7 = 115 then 1 else 0
  let is_begins_with (s: S.seq FStar.UInt8.t) : int =
    if S.length s = 10 && at s 0 = 98 && at s 1 = 101 && at s 2 = 103 && at s 3 = 105 && at s 4 = 110 && at s 5 = 115 && at s 6 = 87 && at s 7 = 105 && at s 8 = 116 && at s 9 = 104 then 1 else 0
  let is_ends_with (s: S.seq FStar.UInt8.t) : int =
    if S.length s = 8 && at s 0 = 101 && at s 1 = 110 && at s 2 = 100 && at s 3 = 115 && at s 4 = 87 && at s 5 = 105 && at s 6 = 116 && at s 7 = 104 then 1 else 0
  let is_replace (s: S.seq FStar.UInt8.t) : int =
    if S.length s = 7 && at s 0 = 114 && at s 1 = 101 && at s 2 = 112 && at s 3 = 108 && at s 4 = 97 && at s 5 = 99 && at s 6 = 101 then 1 else 0
  let is_to_lower_case (s: S.seq FStar.UInt8.t) : int =
    if S.length s = 11 && at s 0 = 116 && at s 1 = 111 && at s 2 = 76 && at s 3 = 111 && at s 4 = 119 && at s 5 = 101 && at s 6 = 114 && at s 7 = 67 && at s 8 = 97 && at s 9 = 115 && at s 10 = 101 then 1 else 0
  let is_to_upper_case (s: S.seq FStar.UInt8.t) : int =
    if S.length s = 11 && at s 0 = 116 && at s 1 = 111 && at s 2 = 85 && at s 3 = 112 && at s 4 = 112 && at s 5 = 101 && at s 6 = 114 && at s 7 = 67 && at s 8 = 97 && at s 9 = 115 && at s 10 = 101 then 1 else 0
  let is_matches (s: S.seq FStar.UInt8.t) : int =
    if S.length s = 7 && at s 0 = 109 && at s 1 = 97 && at s 2 = 116 && at s 3 = 99 && at s 4 = 104 && at s 5 = 101 && at s 6 = 115 then 1 else 0
  let is_is_order_by_child (s: S.seq FStar.UInt8.t) : int =
    if S.length s = 14 && at s 0 = 105 && at s 1 = 115 && at s 2 = 79 && at s 3 = 114 && at s 4 = 100 && at s 5 = 101 && at s 6 = 114 && at s 7 = 66 && at s 8 = 121 && at s 9 = 67 && at s 10 = 104 && at s 11 = 105 && at s 12 = 108 && at s 13 = 100 then 1 else 0
  let is_encode_url (s: S.seq FStar.UInt8.t) : int =
    if S.length s = 9 && at s 0 = 101 && at s 1 = 110 && at s 2 = 99 && at s 3 = 111 && at s 4 = 100 && at s 5 = 101 && at s 6 = 85 && at s 7 = 82 && at s 8 = 76 then 1 else 0
  let snapshot (s: S.seq FStar.UInt8.t) : int =
    if is_val s = 1 then 1
    else if is_child s = 1 then 2
    else if is_parent s = 1 then 3
    else if is_has_child s = 1 then 4
    else if is_has_children s = 1 then 5
    else if is_exists s = 1 then 6
    else if is_get_priority s = 1 then 7
    else if is_is_number s = 1 then 8
    else if is_is_string s = 1 then 9
    else if is_is_boolean s = 1 then 10
    else 0
  let text (s: S.seq FStar.UInt8.t) : int =
    if is_contains s = 1 then 11
    else if is_begins_with s = 1 then 12
    else if is_ends_with s = 1 then 13
    else if is_replace s = 1 then 14
    else if is_to_lower_case s = 1 then 15
    else if is_to_upper_case s = 1 then 16
    else if is_matches s = 1 then 17
    else 0
  let method (s: S.seq FStar.UInt8.t) : int =
    if snapshot s <> 0 then snapshot s
    else if text s <> 0 then text s
    else if is_is_order_by_child s = 1 then 18
    else if is_encode_url s = 1 then 19
    else 0
); /* (the `;` ends the block for scripts/check-proved-c.py) */

#define METHOD_NAME_IS(f) ((_specint)_inline_pulse(RtdbRulesMethods.f (reveal val_name)))

static inline bool femu_rtdb_rules_is_val(_array const uint8_t *name, size_t len)
  _requires(name._length == len)
  _ensures(return == (METHOD_NAME_IS(is_val) == 1))
{
  return len == 3U && name[0] == 'v' && name[1] == 'a' && name[2] == 'l';
}

static inline bool femu_rtdb_rules_is_child(_array const uint8_t *name, size_t len)
  _requires(name._length == len)
  _ensures(return == (METHOD_NAME_IS(is_child) == 1))
{
  return len == 5U && name[0] == 'c' && name[1] == 'h' && name[2] == 'i' && name[3] == 'l' && name[4] == 'd';
}

static inline bool femu_rtdb_rules_is_parent(_array const uint8_t *name, size_t len)
  _requires(name._length == len)
  _ensures(return == (METHOD_NAME_IS(is_parent) == 1))
{
  return len == 6U && name[0] == 'p' && name[1] == 'a' && name[2] == 'r' && name[3] == 'e' && name[4] == 'n' && name[5] == 't';
}

static inline bool femu_rtdb_rules_is_has_child(_array const uint8_t *name, size_t len)
  _requires(name._length == len)
  _ensures(return == (METHOD_NAME_IS(is_has_child) == 1))
{
  return len == 8U && name[0] == 'h' && name[1] == 'a' && name[2] == 's' && name[3] == 'C' && name[4] == 'h' && name[5] == 'i' && name[6] == 'l' && name[7] == 'd';
}

static inline bool femu_rtdb_rules_is_has_children(_array const uint8_t *name, size_t len)
  _requires(name._length == len)
  _ensures(return == (METHOD_NAME_IS(is_has_children) == 1))
{
  return len == 11U && name[0] == 'h' && name[1] == 'a' && name[2] == 's' && name[3] == 'C' && name[4] == 'h' && name[5] == 'i' && name[6] == 'l' && name[7] == 'd' && name[8] == 'r' && name[9] == 'e' && name[10] == 'n';
}

static inline bool femu_rtdb_rules_is_exists(_array const uint8_t *name, size_t len)
  _requires(name._length == len)
  _ensures(return == (METHOD_NAME_IS(is_exists) == 1))
{
  return len == 6U && name[0] == 'e' && name[1] == 'x' && name[2] == 'i' && name[3] == 's' && name[4] == 't' && name[5] == 's';
}

static inline bool femu_rtdb_rules_is_get_priority(_array const uint8_t *name, size_t len)
  _requires(name._length == len)
  _ensures(return == (METHOD_NAME_IS(is_get_priority) == 1))
{
  return len == 11U && name[0] == 'g' && name[1] == 'e' && name[2] == 't' && name[3] == 'P' && name[4] == 'r' && name[5] == 'i' && name[6] == 'o' && name[7] == 'r' && name[8] == 'i' && name[9] == 't' && name[10] == 'y';
}

static inline bool femu_rtdb_rules_is_is_number(_array const uint8_t *name, size_t len)
  _requires(name._length == len)
  _ensures(return == (METHOD_NAME_IS(is_is_number) == 1))
{
  return len == 8U && name[0] == 'i' && name[1] == 's' && name[2] == 'N' && name[3] == 'u' && name[4] == 'm' && name[5] == 'b' && name[6] == 'e' && name[7] == 'r';
}

static inline bool femu_rtdb_rules_is_is_string(_array const uint8_t *name, size_t len)
  _requires(name._length == len)
  _ensures(return == (METHOD_NAME_IS(is_is_string) == 1))
{
  return len == 8U && name[0] == 'i' && name[1] == 's' && name[2] == 'S' && name[3] == 't' && name[4] == 'r' && name[5] == 'i' && name[6] == 'n' && name[7] == 'g';
}

static inline bool femu_rtdb_rules_is_is_boolean(_array const uint8_t *name, size_t len)
  _requires(name._length == len)
  _ensures(return == (METHOD_NAME_IS(is_is_boolean) == 1))
{
  return len == 9U && name[0] == 'i' && name[1] == 's' && name[2] == 'B' && name[3] == 'o' && name[4] == 'o' && name[5] == 'l' && name[6] == 'e' && name[7] == 'a' && name[8] == 'n';
}

static inline bool femu_rtdb_rules_is_contains(_array const uint8_t *name, size_t len)
  _requires(name._length == len)
  _ensures(return == (METHOD_NAME_IS(is_contains) == 1))
{
  return len == 8U && name[0] == 'c' && name[1] == 'o' && name[2] == 'n' && name[3] == 't' && name[4] == 'a' && name[5] == 'i' && name[6] == 'n' && name[7] == 's';
}

static inline bool femu_rtdb_rules_is_begins_with(_array const uint8_t *name, size_t len)
  _requires(name._length == len)
  _ensures(return == (METHOD_NAME_IS(is_begins_with) == 1))
{
  return len == 10U && name[0] == 'b' && name[1] == 'e' && name[2] == 'g' && name[3] == 'i' && name[4] == 'n' && name[5] == 's' && name[6] == 'W' && name[7] == 'i' && name[8] == 't' && name[9] == 'h';
}

static inline bool femu_rtdb_rules_is_ends_with(_array const uint8_t *name, size_t len)
  _requires(name._length == len)
  _ensures(return == (METHOD_NAME_IS(is_ends_with) == 1))
{
  return len == 8U && name[0] == 'e' && name[1] == 'n' && name[2] == 'd' && name[3] == 's' && name[4] == 'W' && name[5] == 'i' && name[6] == 't' && name[7] == 'h';
}

static inline bool femu_rtdb_rules_is_replace(_array const uint8_t *name, size_t len)
  _requires(name._length == len)
  _ensures(return == (METHOD_NAME_IS(is_replace) == 1))
{
  return len == 7U && name[0] == 'r' && name[1] == 'e' && name[2] == 'p' && name[3] == 'l' && name[4] == 'a' && name[5] == 'c' && name[6] == 'e';
}

static inline bool femu_rtdb_rules_is_to_lower_case(_array const uint8_t *name, size_t len)
  _requires(name._length == len)
  _ensures(return == (METHOD_NAME_IS(is_to_lower_case) == 1))
{
  return len == 11U && name[0] == 't' && name[1] == 'o' && name[2] == 'L' && name[3] == 'o' && name[4] == 'w' && name[5] == 'e' && name[6] == 'r' && name[7] == 'C' && name[8] == 'a' && name[9] == 's' && name[10] == 'e';
}

static inline bool femu_rtdb_rules_is_to_upper_case(_array const uint8_t *name, size_t len)
  _requires(name._length == len)
  _ensures(return == (METHOD_NAME_IS(is_to_upper_case) == 1))
{
  return len == 11U && name[0] == 't' && name[1] == 'o' && name[2] == 'U' && name[3] == 'p' && name[4] == 'p' && name[5] == 'e' && name[6] == 'r' && name[7] == 'C' && name[8] == 'a' && name[9] == 's' && name[10] == 'e';
}

static inline bool femu_rtdb_rules_is_matches(_array const uint8_t *name, size_t len)
  _requires(name._length == len)
  _ensures(return == (METHOD_NAME_IS(is_matches) == 1))
{
  return len == 7U && name[0] == 'm' && name[1] == 'a' && name[2] == 't' && name[3] == 'c' && name[4] == 'h' && name[5] == 'e' && name[6] == 's';
}

static inline bool femu_rtdb_rules_is_is_order_by_child(_array const uint8_t *name, size_t len)
  _requires(name._length == len)
  _ensures(return == (METHOD_NAME_IS(is_is_order_by_child) == 1))
{
  return len == 14U && name[0] == 'i' && name[1] == 's' && name[2] == 'O' && name[3] == 'r' && name[4] == 'd' && name[5] == 'e' && name[6] == 'r' && name[7] == 'B' && name[8] == 'y' && name[9] == 'C' && name[10] == 'h' && name[11] == 'i' && name[12] == 'l' && name[13] == 'd';
}

static inline bool femu_rtdb_rules_is_encode_url(_array const uint8_t *name, size_t len)
  _requires(name._length == len)
  _ensures(return == (METHOD_NAME_IS(is_encode_url) == 1))
{
  return len == 9U && name[0] == 'e' && name[1] == 'n' && name[2] == 'c' && name[3] == 'o' && name[4] == 'd' && name[5] == 'e' && name[6] == 'U' && name[7] == 'R' && name[8] == 'L';
}

/* The snapshot method (`val` to `isBoolean`) `name` is, FEMU_RTDB_RULES_M_NONE (0) when it is none. */
static inline uint8_t femu_rtdb_rules_snapshot_method(_array const uint8_t *name, size_t len)
  _requires(name._length == len)
  _ensures((_specint)return == METHOD_NAME_IS(snapshot))
{
  if (femu_rtdb_rules_is_val(name, len)) return 1U; /* VAL */
  if (femu_rtdb_rules_is_child(name, len)) return 2U; /* CHILD */
  if (femu_rtdb_rules_is_parent(name, len)) return 3U; /* PARENT */
  if (femu_rtdb_rules_is_has_child(name, len)) return 4U; /* HAS_CHILD */
  if (femu_rtdb_rules_is_has_children(name, len)) return 5U; /* HAS_CHILDREN */
  if (femu_rtdb_rules_is_exists(name, len)) return 6U; /* EXISTS */
  if (femu_rtdb_rules_is_get_priority(name, len)) return 7U; /* GET_PRIORITY */
  if (femu_rtdb_rules_is_is_number(name, len)) return 8U; /* IS_NUMBER */
  if (femu_rtdb_rules_is_is_string(name, len)) return 9U; /* IS_STRING */
  if (femu_rtdb_rules_is_is_boolean(name, len)) return 10U; /* IS_BOOLEAN */
  return 0U;
}

/* The string method (`contains` to `matches`) `name` is, FEMU_RTDB_RULES_M_NONE (0) when it is none. */
static inline uint8_t femu_rtdb_rules_string_method(_array const uint8_t *name, size_t len)
  _requires(name._length == len)
  _ensures((_specint)return == METHOD_NAME_IS(text))
{
  if (femu_rtdb_rules_is_contains(name, len)) return 11U; /* CONTAINS */
  if (femu_rtdb_rules_is_begins_with(name, len)) return 12U; /* BEGINS_WITH */
  if (femu_rtdb_rules_is_ends_with(name, len)) return 13U; /* ENDS_WITH */
  if (femu_rtdb_rules_is_replace(name, len)) return 14U; /* REPLACE */
  if (femu_rtdb_rules_is_to_lower_case(name, len)) return 15U; /* TO_LOWER_CASE */
  if (femu_rtdb_rules_is_to_upper_case(name, len)) return 16U; /* TO_UPPER_CASE */
  if (femu_rtdb_rules_is_matches(name, len)) return 17U; /* MATCHES */
  return 0U;
}

/* The method `name` is, FEMU_RTDB_RULES_M_NONE (0) when it is none. */
static inline uint8_t femu_rtdb_rules_method_named(_array const uint8_t *name, size_t len)
  _requires(name._length == len)
  _ensures((_specint)return == METHOD_NAME_IS(method))
{
  uint8_t snapshot = femu_rtdb_rules_snapshot_method(name, len);
  if (snapshot != 0U) return snapshot;
  uint8_t text = femu_rtdb_rules_string_method(name, len);
  if (text != 0U) return text;
  if (femu_rtdb_rules_is_is_order_by_child(name, len)) return 18U; /* IS_ORDER_BY_CHILD */
  if (femu_rtdb_rules_is_encode_url(name, len)) return 19U; /* ENCODE_URL */
  return 0U;
}

/* The numbers above are the enumeration's. */
_Static_assert(FEMU_RTDB_RULES_M_VAL == 1, "method number");
_Static_assert(FEMU_RTDB_RULES_M_CHILD == 2, "method number");
_Static_assert(FEMU_RTDB_RULES_M_PARENT == 3, "method number");
_Static_assert(FEMU_RTDB_RULES_M_HAS_CHILD == 4, "method number");
_Static_assert(FEMU_RTDB_RULES_M_HAS_CHILDREN == 5, "method number");
_Static_assert(FEMU_RTDB_RULES_M_EXISTS == 6, "method number");
_Static_assert(FEMU_RTDB_RULES_M_GET_PRIORITY == 7, "method number");
_Static_assert(FEMU_RTDB_RULES_M_IS_NUMBER == 8, "method number");
_Static_assert(FEMU_RTDB_RULES_M_IS_STRING == 9, "method number");
_Static_assert(FEMU_RTDB_RULES_M_IS_BOOLEAN == 10, "method number");
_Static_assert(FEMU_RTDB_RULES_M_CONTAINS == 11, "method number");
_Static_assert(FEMU_RTDB_RULES_M_BEGINS_WITH == 12, "method number");
_Static_assert(FEMU_RTDB_RULES_M_ENDS_WITH == 13, "method number");
_Static_assert(FEMU_RTDB_RULES_M_REPLACE == 14, "method number");
_Static_assert(FEMU_RTDB_RULES_M_TO_LOWER_CASE == 15, "method number");
_Static_assert(FEMU_RTDB_RULES_M_TO_UPPER_CASE == 16, "method number");
_Static_assert(FEMU_RTDB_RULES_M_MATCHES == 17, "method number");
_Static_assert(FEMU_RTDB_RULES_M_IS_ORDER_BY_CHILD == 18, "method number");
_Static_assert(FEMU_RTDB_RULES_M_ENCODE_URL == 19, "method number");
_Static_assert(FEMU_RTDB_RULES_M_NONE == 0 && FEMU_RTDB_RULES_M_COUNT == 20, "method count");

#endif
