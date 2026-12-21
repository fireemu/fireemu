#ifndef FEMU_CLI_WATCH_POLICY_H
#define FEMU_CLI_WATCH_POLICY_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* The catalog is one allocation, including the declarations that were present before the reload. */
static inline bool cli_catalog_total(size_t count, size_t extra, size_t limit, _out size_t *total)
  _ensures(return == ((_specint)count + (_specint)extra <= (_specint)limit))
  _ensures((_specint)*total == (return ? (_specint)count + (_specint)extra : 0))
  _ensures(*total <= limit)
{
  if (count > limit || extra > limit - count) {
    *total = 0U;
    return false;
  }
  *total = count + extra;
  return true;
}

/* -1 refuses publication, 0 means no note, 1 and 2 select singular and plural. */
static inline int cli_search_note(bool installed, size_t count)
  _ensures(return == (!installed ? -1 : count == 0 ? 0 : count == 1 ? 1 : 2))
{
  if (!installed) return -1;
  if (count == 0U) return 0;
  return count == 1U ? 1 : 2;
}

#define CLI_WATCH_INDEX 0U
#define CLI_WATCH_EMPTY_RULES 1U
#define CLI_WATCH_TARGET 2U
#define CLI_WATCH_BUCKET 3U
#define CLI_WATCH_DEFAULT 4U
#define CLI_WATCH_DATABASE 5U

/* Empty rules must be rejected before the setters can interpret the file as a request to clear the ruleset. */
static inline uint32_t cli_watch_destination(bool index_file, size_t size, bool target, bool storage, bool default_db)
  _ensures(return == (index_file ? 0 : size == 0 ? 1 : target ? 2 : storage ? 3 : default_db ? 4 : 5))
{
  if (index_file) return CLI_WATCH_INDEX;
  if (size == 0U) return CLI_WATCH_EMPTY_RULES;
  if (target) return CLI_WATCH_TARGET;
  if (storage) return CLI_WATCH_BUCKET;
  return default_db ? CLI_WATCH_DEFAULT : CLI_WATCH_DATABASE;
}

static inline uint64_t up_now_ms(uint64_t ns)
  _ensures(return == ns / 1000000)
  _ensures(return <= 18446744073709)
{
  return ns / 1000000U;
}

/* Each deadline uses a converted nanosecond clock and either the confirmation delay or bounded retry delay. */
static inline uint64_t cli_watch_after(uint64_t ns, uint32_t delay)
  _ensures((_specint)return == (_specint)ns / 1000000 + (_specint)delay)
  _ensures(return >= ns / 1000000)
{
  return up_now_ms(ns) + delay;
}

static inline bool cli_watch_due(bool has_path, uint64_t next, uint64_t now)
  _ensures(return == (has_path && next <= now))
{
  return has_path && now >= next;
}

static inline uint64_t cli_watch_deadline(bool has_path, uint64_t next, uint64_t deadline)
  _ensures(return == (has_path && next < deadline ? next : deadline))
  _ensures(return <= deadline)
{
  return has_path && next < deadline ? next : deadline;
}

static inline uint64_t cli_watch_remaining(uint64_t deadline, uint64_t now)
  _ensures(return == (deadline > now ? deadline - now : 0))
  _ensures(return <= deadline)
{
  return deadline <= now ? 0U : deadline - now;
}

/* A read error has a positive errno, a parse error has a digest, and success clears any earlier failure. */
static inline bool cli_watch_same_error(int failure, int previous, bool same_digest)
  _ensures(return == (failure == previous && same_digest))
{
  return failure == previous && same_digest;
}

#endif
