#ifndef FEMU_FS_QUERY_METRICS_H
#define FEMU_FS_QUERY_METRICS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* Proof group: metrics_limits */

/* Both caps include the offset. A negative count cap has already been rejected during query validation. */
static inline uint64_t femu_fs_query_entry_cap(bool limited, uint32_t limit, uint32_t offset, bool capped, int64_t count)
  _requires(!capped || count >= 0)
  _ensures(!limited && !capped ==> return == 0)
  _ensures(limited && (!capped || (_specint)limit < (_specint)count) ==> (_specint)return == (_specint)limit + (_specint)offset)
  _ensures(capped && (!limited || (_specint)limit >= (_specint)count) ==> (_specint)return == (_specint)count + (_specint)offset)
{
  if (!limited && !capped) return 0U;
  if (capped && (!limited || (uint64_t)count <= (uint64_t)limit)) return (uint64_t)count + (uint64_t)offset;
  return (uint64_t)limit + (uint64_t)offset;
}

/* A document query peeks one entry beyond the cap only if an additional entry exists. Aggregations never peek. */
static inline uint64_t femu_fs_query_entries(uint64_t total, bool bounded, uint64_t cap, bool peek)
  _ensures(return == (!bounded || total <= cap ? total : peek ? cap + 1 : cap))
  _ensures(return <= total)
{
  if (!bounded || total <= cap) return total;
  return peek ? cap + 1U : cap;
}

/* Clamp a Cartesian product before sizing the array of reported indexes, even when the full product would overflow. */
static inline size_t femu_fs_query_plan_count(size_t used, size_t scans, size_t members)
  _requires(used <= 1024)
  _ensures(used <= return && return <= 1024)
  _ensures((_specint)used + (_specint)scans * (_specint)members <= 1024 ==>
           (_specint)return == (_specint)used + (_specint)scans * (_specint)members)
  _ensures((_specint)used + (_specint)scans * (_specint)members > 1024 ==> return == 1024)
{
  if (scans == 0U || members == 0U) return used;
  if (scans > 1024U || members > 1024U) return 1024U;
  uint64_t add = (uint64_t)scans * (uint64_t)members;
  if (add > 1024U - (uint64_t)used) return 1024U;
  return used + (size_t)add;
}

/* Plan summary modes. A non-aggregate zero limit suppresses even the reported indexes of a planned query. */
static inline uint32_t femu_fs_query_plan_mode(uint32_t plan, bool aggregation, bool empty)
  _ensures(return == (plan != 0 && plan != 1 && plan != 3 ? 0 : empty && !aggregation ? 1 : 2))
{
  if (plan != 0U && plan != 1U && plan != 3U) return 0U;
  return empty && !aggregation ? 1U : 2U;
}

/* Only unconstrained collection scans in name order have an unplanned cost model. The only supported aggregation is a single count. */
static inline bool femu_fs_query_modeled(bool aggregation, bool count, bool group, bool filtered, bool nearest, bool cursor,
                                         size_t order_count, bool name)
  _ensures(return == ((!aggregation || count) && !group && !filtered && !nearest && !cursor &&
                      (order_count == 0 || (order_count == 1 && name))))
{
  if ((aggregation && !count) || group || filtered || nearest || cursor) return false;
  return order_count == 0U || (order_count == 1U && name);
}

/* Proof group: metrics_billing */

/* A nonempty block of up to 100 vector entries or 1000 aggregate entries costs one read. Avoid adding to the unbounded input. */
static inline uint64_t femu_fs_query_blocks(uint64_t entries, bool vector)
  _ensures(entries == 0 ==> return == 0)
  _ensures(entries > 0 && vector ==> return == (entries - 1) / 100 + 1)
  _ensures(entries > 0 && !vector ==> return == (entries - 1) / 1000 + 1)
  _ensures(return <= 184467440737095517ULL)
{
  if (entries == 0U) return 0U;
  return vector ? (entries - 1U) / 100U + 1U : (entries - 1U) / 1000U + 1U;
}

/* A vector query adds the documents actually returned to its entry charge. Nonpositive result counts add nothing. */
static inline uint64_t femu_fs_query_vector_reads(int64_t results, uint64_t entries, _out uint64_t *documents)
  _ensures((_specint)*documents == (results > 0 ? (_specint)results : 0))
  _ensures(entries == 0 ==> return == *documents)
  _ensures(entries > 0 ==> return == *documents + (entries - 1) / 100 + 1)
{
  *documents = results > 0 ? (uint64_t)results : 0U;
  return *documents + femu_fs_query_blocks(entries, true);
}

/* Only modeled executions emit a read count. A zero charge is still billed as one operation. */
static inline uint64_t femu_fs_query_bill(bool modeled, uint64_t reads)
  _ensures(return == (!modeled ? 0 : reads == 0 ? 1 : reads))
{
  if (!modeled) return 0U;
  return reads == 0U ? 1U : reads;
}

/* An empty planned aggregation reports one index entry scanned and no billable entries. */
static inline uint64_t femu_fs_query_aggregate_scans(bool empty, uint64_t entries, _out uint64_t *billable)
  _ensures(return == (empty ? 1 : entries))
  _ensures(*billable == (empty ? 0 : entries))
{
  *billable = empty ? 0U : entries;
  return empty ? 1U : entries;
}

#endif
