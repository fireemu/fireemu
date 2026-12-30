#ifndef FEMU_AUTH_QUERY_H
#define FEMU_AUTH_QUERY_H

#include "femu_slice.h"

#define FEMU_AUTH_QUERY_UNIMPLEMENTED 0U
#define FEMU_AUTH_QUERY_COUNT 1U
#define FEMU_AUTH_QUERY_ASC 2U
#define FEMU_AUTH_QUERY_DESC 3U

/* The emulator supports a single filter. Literal false selects count only and exact DESC reverses the order. */
static inline uint32_t femu_auth_query_mode(size_t clauses, bool count_only, bool desc)
  _ensures(return <= 3)
  _ensures((return == 0) == (clauses > 1))
  _ensures((return == 1) == (clauses <= 1 && count_only))
  _ensures((return == 2) == (clauses <= 1 && !count_only && !desc))
  _ensures((return == 3) == (clauses <= 1 && !count_only && desc))
{
  if (clauses > 1U) return FEMU_AUTH_QUERY_UNIMPLEMENTED;
  if (count_only) return FEMU_AUTH_QUERY_COUNT;
  return desc ? FEMU_AUTH_QUERY_DESC : FEMU_AUTH_QUERY_ASC;
}

#ifndef C2PULSE
#include "femu_json.h"
#include "femu_auth_extra_scan.h"

static inline uint32_t femu_auth_query_fields(const femu_json_val_t *expression,
                                              const femu_json_val_t *info,
                                              const femu_json_val_t *order) {
  size_t clauses = expression != NULL && expression->kind == FEMU_JSON_ARRAY ? expression->u.array_val.count : 0U;
  bool count_only = info != NULL && info->kind == FEMU_JSON_BOOL && !info->u.bool_val;
  bool desc = order != NULL && order->kind == FEMU_JSON_STRING && femu_auth_query_desc(order->u.str_val.ptr, order->u.str_val.len);
  return femu_auth_query_mode(clauses, count_only, desc);
}
#endif

#endif
