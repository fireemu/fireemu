#ifndef FEMU_RTDB_RULES_DECISIONS_SCAN_H
#define FEMU_RTDB_RULES_DECISIONS_SCAN_H

#include "femu_rtdb_rules_name_scan.h"
#include "femu_rtdb_rules_values_scan.h"

#define FEMU_RTDB_QUERY_NULL 0U
#define FEMU_RTDB_QUERY_TRUE 1U
#define FEMU_RTDB_QUERY_FALSE 2U
#define FEMU_RTDB_QUERY_KEY 3U
#define FEMU_RTDB_QUERY_PRIORITY 4U

/* A REST GET without an explicit query orders by key. A stream orders by priority. A write has no default ordering. */
static inline uint8_t femu_rtdb_decision_default(uint8_t member, uint32_t kind)
  _ensures(return == (member == 3 ? (kind == 0 ? 1 : 2) : member == 5 ? (kind == 1 ? 1 : 2) :
                      member == 4 ? 2 : member == 1 && kind != 2 ? (kind == 0 ? 3 : 4) : 0))
{
  if (member == FEMU_RTDB_QNAME_ORDER_BY_KEY) return kind == FEMU_RTDB_READ_GET ? FEMU_RTDB_QUERY_TRUE : FEMU_RTDB_QUERY_FALSE;
  if (member == FEMU_RTDB_QNAME_ORDER_BY_PRIORITY) return kind == FEMU_RTDB_READ_STREAM ? FEMU_RTDB_QUERY_TRUE : FEMU_RTDB_QUERY_FALSE;
  if (member == FEMU_RTDB_QNAME_ORDER_BY_VALUE) return FEMU_RTDB_QUERY_FALSE;
  if (member != FEMU_RTDB_QNAME_ORDER_BY || kind == FEMU_RTDB_READ_CHECK) return FEMU_RTDB_QUERY_NULL;
  return kind == FEMU_RTDB_READ_GET ? FEMU_RTDB_QUERY_KEY : FEMU_RTDB_QUERY_PRIORITY;
}

/* Resolve the three boolean properties separately from the ordering value and the selected child path. */
static inline uint8_t femu_rtdb_decision_order(uint8_t member, uint32_t order)
  _ensures(return == (member == 3 ? (order == 1 ? 1 : 2) : member == 4 ? (order == 2 ? 1 : 2) :
                      member == 5 ? (order == 0 ? 1 : 2) : 0))
{
  if (member == FEMU_RTDB_QNAME_ORDER_BY_KEY) return order == FEMU_RTDB_ORDER_KEY ? FEMU_RTDB_QUERY_TRUE : FEMU_RTDB_QUERY_FALSE;
  if (member == FEMU_RTDB_QNAME_ORDER_BY_VALUE) return order == FEMU_RTDB_ORDER_VALUE ? FEMU_RTDB_QUERY_TRUE : FEMU_RTDB_QUERY_FALSE;
  if (member == FEMU_RTDB_QNAME_ORDER_BY_PRIORITY) return order == FEMU_RTDB_ORDER_PRIORITY ? FEMU_RTDB_QUERY_TRUE : FEMU_RTDB_QUERY_FALSE;
  return FEMU_RTDB_QUERY_NULL;
}

#define FEMU_RTDB_QUERY_BEGIN 1U
#define FEMU_RTDB_QUERY_END 2U

/* equalTo is reconstructed from equal endpoint values only when the upper bound is inclusive. */
static inline uint8_t femu_rtdb_decision_bound(uint8_t member, bool start, bool end, bool inclusive, bool equal)
  _ensures(return == (member == 8 && start ? 1 : member == 9 && end && inclusive ? 2 :
                      member == 10 && end && !inclusive ? 2 : member == 11 && start && end && inclusive && equal ? 1 : 0))
{
  if (member == FEMU_RTDB_QNAME_START_AT && start) return FEMU_RTDB_QUERY_BEGIN;
  if (member == FEMU_RTDB_QNAME_END_AT && end && inclusive) return FEMU_RTDB_QUERY_END;
  if (member == FEMU_RTDB_QNAME_END_BEFORE && end && !inclusive) return FEMU_RTDB_QUERY_END;
  if (member == FEMU_RTDB_QNAME_EQUAL_TO && start && end && inclusive && equal) return FEMU_RTDB_QUERY_BEGIN;
  return FEMU_RTDB_QUERY_NULL;
}

/* The opposite limit is exposed as null, even when the query has a numeric limit. */
static inline bool femu_rtdb_decision_limit(uint8_t member, uint32_t kind)
  _ensures(return == ((member == 6 && kind == 1) || (member == 7 && kind == 2)))
{
  if (member == FEMU_RTDB_QNAME_LIMIT_TO_FIRST) return kind == FEMU_RTDB_LIMIT_FIRST;
  return member == FEMU_RTDB_QNAME_LIMIT_TO_LAST && kind == FEMU_RTDB_LIMIT_LAST;
}

#define FEMU_RTDB_SNAPSHOT_OTHER 0U
#define FEMU_RTDB_SNAPSHOT_ROOT 1U
#define FEMU_RTDB_SNAPSHOT_BEFORE 2U
#define FEMU_RTDB_SNAPSHOT_AFTER 3U
#define FEMU_RTDB_SNAPSHOT_INVALID 4U

/* Only writes supply a second tree. A read of newData fails and cannot fall back to a wildcard. */
static inline uint8_t femu_rtdb_decision_snapshot(uint8_t name, bool has_new)
  _ensures(return == (name == 3 ? 1 : name == 4 ? 2 : name == 5 ? (has_new ? 3 : 4) : 0))
{
  if (name == FEMU_RTDB_VAR_ROOT) return FEMU_RTDB_SNAPSHOT_ROOT;
  if (name == FEMU_RTDB_VAR_DATA) return FEMU_RTDB_SNAPSHOT_BEFORE;
  if (name == FEMU_RTDB_VAR_NEW_DATA) return has_new ? FEMU_RTDB_SNAPSHOT_AFTER : FEMU_RTDB_SNAPSHOT_INVALID;
  return FEMU_RTDB_SNAPSHOT_OTHER;
}

/* Six names reuse the same opaque identity across observations within an evaluation. Other results always get a fresh identity. */
static inline uint8_t femu_rtdb_decision_identity(uint8_t name)
  _ensures(return == (name == 4 ? 0 : name == 5 ? 1 : name == 3 ? 2 : name == 1 ? 3 : name == 6 ? 4 : name == 7 ? 5 : 6))
  _ensures(return <= 6)
{
  if (name == FEMU_RTDB_VAR_DATA) return 0U;
  if (name == FEMU_RTDB_VAR_NEW_DATA) return 1U;
  if (name == FEMU_RTDB_VAR_ROOT) return 2U;
  if (name == FEMU_RTDB_VAR_AUTH) return 3U;
  if (name == FEMU_RTDB_VAR_QUERY) return 4U;
  if (name == FEMU_RTDB_VAR_HTTP) return 5U;
  return 6U;
}

/* Only these receiver kinds can expose methods. Observations of arguments are suppressed for other receivers. */
static inline bool femu_rtdb_decision_callable(uint8_t kind)
  _ensures(return == (kind == 11 || kind == 3 || kind == 4 || kind == 12 || kind == 13))
{
  return kind == V_SNAP || kind == V_STR || kind == V_UNITS || kind == V_QUERY || kind == V_HTTP;
}

#define FEMU_RTDB_CHAIN_TAKE 0U
#define FEMU_RTDB_CHAIN_STOP 1U
#define FEMU_RTDB_CHAIN_OBSERVE 2U

/* Once a boolean is decisive, only the optional prefix observations remain. Its remaining operands must never run. */
static inline uint8_t femu_rtdb_decision_chain(uint32_t op, bool value, bool observations)
  _requires(op == FEMU_RTDB_RULES_OP_AND || op == FEMU_RTDB_RULES_OP_OR)
  _ensures(return == ((op == 11 ? !value : value) ? (observations ? 2 : 1) : 0))
{
  bool decided = op == FEMU_RTDB_RULES_OP_AND ? !value : value;
  if (!decided) return FEMU_RTDB_CHAIN_TAKE;
  return observations ? FEMU_RTDB_CHAIN_OBSERVE : FEMU_RTDB_CHAIN_STOP;
}

/* A rule can grant access only on successful evaluation to the boolean true. */
static inline bool femu_rtdb_decision_grants(bool succeeded, uint8_t kind, bool value)
  _ensures(return == (succeeded && kind == 1 && value))
{
  return succeeded && kind == V_BOOL && value;
}

#endif
