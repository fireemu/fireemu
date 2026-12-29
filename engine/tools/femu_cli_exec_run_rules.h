#ifndef FEMU_CLI_EXEC_RUN_RULES_H
#define FEMU_CLI_EXEC_RUN_RULES_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* Compare monotonic timestamps without converting the full seconds difference to nanoseconds. */
static inline bool femu_exec_repeat_window(int64_t now, int64_t ns, int64_t first, int64_t first_ns)
  _requires(ns >= 0 && ns < 1000000000 && first_ns >= 0 && first_ns < 1000000000)
  _ensures(return == (((_specint)now - (_specint)first) * 1000000000 + (_specint)ns - (_specint)first_ns >= 500000000))
{
  if (now < first) return false;
  if (now == first) return ns - first_ns >= 500000000;
  if (now - 1 > first) return true;
  return first_ns - ns <= 500000000;
}

enum { FEMU_EXEC_OWNER_OPEN, FEMU_EXEC_OWNER_CLOSED, FEMU_EXEC_OWNER_READ };
static inline uint32_t femu_exec_owner_poll(int32_t result, bool interrupted, bool closed, bool readable)
  _ensures(return == (result < 0 ? (interrupted ? 0 : 1) : closed ? 1 : readable ? 2 : 0))
{
  if (result < 0) return interrupted ? FEMU_EXEC_OWNER_OPEN : FEMU_EXEC_OWNER_CLOSED;
  if (closed) return FEMU_EXEC_OWNER_CLOSED;
  return readable ? FEMU_EXEC_OWNER_READ : FEMU_EXEC_OWNER_OPEN;
}

enum { FEMU_EXEC_WAIT, FEMU_EXEC_WAIT_ERROR, FEMU_EXEC_REAPED, FEMU_EXEC_FORCED };
static inline uint32_t femu_exec_child_wait(bool failed, bool reaped, bool forced)
  _ensures(return == (failed ? 1 : reaped ? 2 : forced ? 3 : 0))
{
  if (failed) return FEMU_EXEC_WAIT_ERROR;
  if (reaped) return FEMU_EXEC_REAPED;
  return forced ? FEMU_EXEC_FORCED : FEMU_EXEC_WAIT;
}

/* Do not consume the owner's stdin once shutdown has started or a stop is already requested. */
enum { FEMU_EXEC_WAIT_GRACE, FEMU_EXEC_FORWARD, FEMU_EXEC_CHECK_OWNER };
static inline uint32_t femu_exec_stop_action(bool armed, bool pending, bool daemon_gone)
  _ensures(return == (armed ? 0 : pending || daemon_gone ? 1 : 2))
{
  if (armed) return FEMU_EXEC_WAIT_GRACE;
  return pending || daemon_gone ? FEMU_EXEC_FORWARD : FEMU_EXEC_CHECK_OWNER;
}

static inline bool femu_exec_deadline_elapsed(int64_t now, int64_t ns, int64_t deadline, int64_t deadline_ns)
  _ensures(return == (now > deadline || (now == deadline && ns >= deadline_ns)))
{
  if (now != deadline) return now > deadline;
  return ns >= deadline_ns;
}

/* A requested seed file may be published only at a new path. Failure to inspect the path is a refusal. */
static inline bool femu_exec_seed_available(bool requested, bool exists, bool absent)
  _ensures(return == (!requested || (!exists && absent)))
{
  if (!requested) return true;
  return !exists && absent;
}

/* Both lengths include an opening brace. Drop the original brace and the prefix's terminating NUL before publication. */
static inline size_t femu_exec_seed_capacity(size_t prefix, size_t length, bool object, size_t limit, _out size_t *used)
  _requires(prefix >= 2)
  _ensures((_specint)return == (!object || length == 0 || (_specint)prefix + (_specint)length > (_specint)limit ? 0 : (_specint)prefix + (_specint)length))
  _ensures(return == 0 ==> *used == 0)
  _ensures(return > 0 ==> *used == return - 2 && *used >= prefix - 1 && *used < return)
{
  *used = 0U;
  if (!object || !length || prefix > limit || length > limit - prefix) return 0U;
  size_t cap = prefix + length;
  *used = cap - 2U;
  return cap;
}

enum { FEMU_EXEC_READY, FEMU_EXEC_INCOMPLETE, FEMU_EXEC_BAD_ENV, FEMU_EXEC_UNPUBLISHED };
static inline uint32_t femu_exec_ready_status(bool complete, bool prepared, bool requested, bool published)
  _ensures(return == (!complete ? 1 : !prepared ? 2 : requested && !published ? 3 : 0))
{
  if (!complete) return FEMU_EXEC_INCOMPLETE;
  if (!prepared) return FEMU_EXEC_BAD_ENV;
  return requested && !published ? FEMU_EXEC_UNPUBLISHED : FEMU_EXEC_READY;
}

/* The daemon stopping before readiness is an error even when it reports success. */
static inline int32_t femu_exec_early_exit(bool reaped, int32_t status)
  _ensures(return == (reaped && status != 0 ? status : 1))
{
  if (!reaped || !status) return 1;
  return status;
}

/* Preserve a command failure. A failed shutdown changes a successful command status to 1. */
static inline int32_t femu_exec_shutdown_result(int32_t command, bool failed, int32_t daemon)
  _ensures(return == (command != 0 ? command : failed || daemon != 0 ? 1 : 0))
{
  if (command) return command;
  return failed || daemon ? 1 : 0;
}

/* Whether a run writes its diagnostic bundle: only when one was asked for and the run failed, and only a daemon that
 * still answers can give it. */
enum { FEMU_EXEC_NO_DUMP, FEMU_EXEC_DUMP, FEMU_EXEC_DUMP_LATE };
static inline uint32_t femu_exec_dump_action(bool requested, int32_t status, bool answering)
  _ensures(return == (!requested || status == 0 ? 0 : answering ? 1 : 2))
{
  if (!requested || !status) return FEMU_EXEC_NO_DUMP;
  return answering ? FEMU_EXEC_DUMP : FEMU_EXEC_DUMP_LATE;
}

static inline bool femu_exec_assertion_env_install(bool opt_in, bool has_value)
  _ensures(return == (opt_in && has_value))
{
  return opt_in && has_value;
}

#endif
