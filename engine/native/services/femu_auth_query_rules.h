#ifndef FEMU_AUTH_QUERY_RULES_H
#define FEMU_AUTH_QUERY_RULES_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* Option order puts missing text before any supplied string, including the empty string. */
static inline int32_t auth_cmp_optional_text(bool left, bool right, int32_t comparison)
  _ensures(return == (left ? (right ? comparison : 1) : (right ? -1 : 0)))
{
  if (!left) return right ? -1 : 0;
  return right ? comparison : 1;
}

/* Reverse the selected field only. Ties use ascending UID except when UID itself is the selected field. */
static inline int32_t femu_auth_query_order(bool id, bool desc, int32_t field, int32_t uid)
  _ensures(return == (!id && field == 0 ? uid :
                      (desc ? ((id ? uid : field) < 0 ? 1 : ((id ? uid : field) > 0 ? -1 : 0)) : (id ? uid : field))))
  _ensures((return == 0) == (uid == 0 && (id || field == 0)))
{
  if (!id && field == 0) return uid;
  int32_t value = id ? uid : field;
  if (!desc) return value;
  if (value < 0) return 1;
  return value > 0 ? -1 : 0;
}

/* Email and phone selectors require a stored nonempty value. No selector matches every account. */
static inline bool auth_query_matches(int32_t selector, size_t email, bool email_equal, size_t phone, bool phone_equal, bool uid_equal)
  _ensures(return == (selector == 1 ? (email > 0 && email_equal) :
                     (selector == 2 ? (phone > 0 && phone_equal) : (selector == 3 ? uid_equal : true))))
{
  if (selector == 1) return email > 0U && email_equal;
  if (selector == 2) return phone > 0U && phone_equal;
  if (selector == 3) return uid_equal;
  return true;
}

/* Count only stored account objects. A decode allocation failure or exhausted counter aborts the range scan. */
static inline uint32_t femu_auth_query_scan(bool oom, bool parsed, bool object, bool list, size_t count, size_t limit, _out size_t *next)
  _ensures(return == (oom ? 0 : (!parsed || !object ? 1 : (count >= limit ? 0 : (list ? 3 : 2)))))
  _ensures(return < 2 ==> *next == count)
  _ensures(return >= 2 ==> (*next == count + 1 && *next <= limit))
{
  *next = count;
  if (oom) return 0U;
  if (!parsed || !object) return 1U;
  if (count >= limit) return 0U;
  *next = count + 1U;
  return list ? 3U : 2U;
}

/* A single object is a one-clause expression. Reject scalars and arrays longer than 128 before indexing. */
static inline bool femu_auth_query_expression(bool present, bool object, bool array, size_t count, _out size_t *clauses)
  _ensures(return == (!present || object || (array && count <= 128)))
  _ensures(*clauses == (!present || !return ? 0 : (object ? 1 : count)))
  _ensures(*clauses <= 128)
{
  *clauses = 0U;
  if (!present) return true;
  if (!object && (!array || count > 128U)) return false;
  *clauses = object ? 1U : count;
  return true;
}

/* Null selectors are ignored. Other selectors have a byte limit and reject control characters. */
static inline bool femu_auth_query_value(bool absent, bool text, size_t length, bool control)
  _ensures(return == (absent || (text && length <= 4096 && !control)))
{
  return absent || (text && length <= 4096U && !control);
}

/* Only the first expression contributes a filter. Its first nonempty field wins in email, phone, UID order. */
static inline uint32_t femu_auth_query_primary(bool first, size_t email, size_t phone, size_t uid)
  _ensures(return == (!first ? 0 : (email > 0 ? 1 : (phone > 0 ? 2 : (uid > 0 ? 3 : 0)))))
  _ensures(return <= 3)
{
  if (!first) return 0U;
  if (email > 0U) return 1U;
  if (phone > 0U) return 2U;
  return uid > 0U ? 3U : 0U;
}

/* Values zero through four correspond to auth_sort_field_t. Five is an unknown enum label. */
static inline uint32_t femu_auth_query_sort(bool name, bool creation, bool login, bool email, bool uid, bool unspecified)
  _ensures(return == (name ? 1 : (creation ? 2 : (login ? 3 : (email ? 4 : (uid || unspecified ? 0 : 5))))))
{
  if (name) return 1U;
  if (creation) return 2U;
  if (login) return 3U;
  if (email) return 4U;
  return uid || unspecified ? 0U : 5U;
}

/* An absent order defaults to ascending. Present values must be recognized strings. */
static inline uint32_t femu_auth_query_direction(bool present, bool text, bool desc, bool asc, bool unspecified)
  _ensures(return == (!present ? 1 : (!text ? 0 : (desc ? 2 : (asc || unspecified ? 1 : 0)))))
{
  if (!present) return 1U;
  if (!text) return 0U;
  if (desc) return 2U;
  return asc || unspecified ? 1U : 0U;
}

/* Count-only queries reject explicit pagination. A negative integer offset gets a different response from a malformed offset. */
static inline uint32_t femu_auth_query_window(bool list, bool has_limit, bool has_offset, bool limit_ok,
                                             int64_t limit, bool offset_ok, int64_t offset)
  _ensures(return == (!list ? (has_limit || has_offset ? 1 : 0) :
                      (!limit_ok || limit < 0 || limit > 10000 ? 2 : (!offset_ok ? 3 : (offset < 0 ? 4 : 0)))))
  _ensures(list && return == 0 ==> (limit >= 0 && limit <= 10000 && offset >= 0))
{
  if (!list) return has_limit || has_offset ? 1U : 0U;
  if (!limit_ok || limit < 0 || limit > 10000) return 2U;
  if (!offset_ok) return 3U;
  return offset < 0 ? 4U : 0U;
}

/* Clamp the 64-bit offset before narrowing to size_t. The complete returned page fits in the matched prefix. */
static inline size_t femu_auth_query_page(size_t matched, uint64_t offset, size_t limit, _out size_t *first)
  _ensures((_specint)*first == ((_specint)offset < (_specint)matched ? (_specint)offset : (_specint)matched))
  _ensures(*first <= matched && return <= matched - *first && return <= limit)
  _ensures(return == matched - *first || return == limit)
{
  *first = offset < matched ? (size_t)offset : matched;
  size_t rest = matched - *first;
  return rest < limit ? rest : limit;
}

#endif
