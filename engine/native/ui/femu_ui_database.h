#ifndef FEMU_UI_DATABASE_H
#define FEMU_UI_DATABASE_H

#include <stdint.h>
#include <stdbool.h>
#include "pal.h"

#define FEMU_UI_DB_UNKNOWN 0U
#define FEMU_UI_DB_LIST 1U
#define FEMU_UI_DB_RULES 2U
#define FEMU_UI_DB_REQUEST 3U
#define FEMU_UI_DB_DATA 4U

/* Separate admin operations from a request made under the selected rules. */
static inline uint32_t femu_ui_database_action(bool list, bool rules, bool request, bool data)
  _requires(!(list && rules) && !(request && data))
  _ensures(return == (list ? 1 : (rules ? 2 : (request ? 3 : (data ? 4 : 0)))))
{
  if (list) return FEMU_UI_DB_LIST;
  if (rules) return FEMU_UI_DB_RULES;
  if (request) return FEMU_UI_DB_REQUEST;
  if (data) return FEMU_UI_DB_DATA;
  return FEMU_UI_DB_UNKNOWN;
}

#define FEMU_UI_DB_TARGET_BAD_LIST 1U
#define FEMU_UI_DB_TARGET_LIST 2U
#define FEMU_UI_DB_TARGET_BAD_RULES 3U
#define FEMU_UI_DB_TARGET_RULES 4U
#define FEMU_UI_DB_TARGET_DATA 5U

/* List requests accept no target or body. Rules use a fixed target. Other operations permit a custom path. */
static inline uint32_t femu_ui_database_target(uint32_t action, bool name, bool path, bool query, uint64_t bytes)
  _requires(action >= 1 && action <= 4)
  _ensures(return == (action == 1 && (name || path || query || bytes != 0) ? 1 : (action == 1 ? 2 : (action == 2 && (path || query) ? 3 : (action == 2 ? 4 : 5)))))
{
  if (action == 1 && (name || path || query || bytes != 0)) return FEMU_UI_DB_TARGET_BAD_LIST;
  if (action == 1) return FEMU_UI_DB_TARGET_LIST;
  if (action == 2 && (path || query)) return FEMU_UI_DB_TARGET_BAD_RULES;
  if (action == 2) return FEMU_UI_DB_TARGET_RULES;
  return FEMU_UI_DB_TARGET_DATA;
}

#define FEMU_UI_DISCOVERY_ROUTE_EXPIRED 1U
#define FEMU_UI_DISCOVERY_ROUTE_LIST 2U
#define FEMU_UI_DISCOVERY_ROUTE_MISSING 3U
#define FEMU_UI_DISCOVERY_ROUTE_FORWARD 4U

/* Check that the session still exists before returning a list or forwarding a member request. */
static inline uint32_t femu_ui_discovery_route(bool live, bool named, bool member)
  _requires(!member || named)
  _ensures(return == (!live ? 1 : (!named ? 2 : (!member ? 3 : 4))))
{
  if (!live) return FEMU_UI_DISCOVERY_ROUTE_EXPIRED;
  if (!named) return FEMU_UI_DISCOVERY_ROUTE_LIST;
  if (!member) return FEMU_UI_DISCOVERY_ROUTE_MISSING;
  return FEMU_UI_DISCOVERY_ROUTE_FORWARD;
}

#define FEMU_UI_DISCOVERY_OK 0U
#define FEMU_UI_DISCOVERY_FAILED 1U
#define FEMU_UI_DISCOVERY_OOM 2U
#define FEMU_UI_DISCOVERY_INVALID 3U

/* Distinguish remote refusal, local allocation failure and malformed discovery JSON. */
static inline uint32_t femu_ui_discovery_reply(uint32_t status, bool oom, bool parsed, bool array)
  _requires(status >= 200 && status <= 599)
  _ensures(return == (status != 200 ? 1 : (oom ? 2 : (!parsed || !array ? 3 : 0))))
{
  if (status != 200) return FEMU_UI_DISCOVERY_FAILED;
  if (oom) return FEMU_UI_DISCOVERY_OOM;
  if (!parsed || !array) return FEMU_UI_DISCOVERY_INVALID;
  return FEMU_UI_DISCOVERY_OK;
}

#define FEMU_UI_PARAM_UNKNOWN 1U
#define FEMU_UI_PARAM_IGNORE 2U
#define FEMU_UI_PARAM_DUPLICATE 3U
#define FEMU_UI_PARAM_STORE 4U

/* Unknown parameters are retained for duplicate detection. Only database requests store recognized values. */
static inline uint32_t femu_ui_parameter_policy(bool known, bool pubsub, bool duplicate)
  _requires(!duplicate || (known && !pubsub))
  _ensures(return == (!known ? 1 : (pubsub ? 2 : (duplicate ? 3 : 4))))
{
  if (!known) return FEMU_UI_PARAM_UNKNOWN;
  if (pubsub) return FEMU_UI_PARAM_IGNORE;
  if (duplicate) return FEMU_UI_PARAM_DUPLICATE;
  return FEMU_UI_PARAM_STORE;
}

#define FEMU_UI_SERVICE_NO_PUBSUB 1U
#define FEMU_UI_SERVICE_NO_DATABASE 2U

/* Availability errors take precedence over payload limits. */
static inline uint32_t femu_ui_service_status(uint16_t port, bool ps, uint64_t bytes, uint64_t limit)
  _requires(limit > 0)
  _ensures(return == (port == 0 && ps ? 1 : (port == 0 ? 2 : (bytes > limit ? 413 : 200))))
{
  if (port == 0 && ps) return FEMU_UI_SERVICE_NO_PUBSUB;
  if (port == 0) return FEMU_UI_SERVICE_NO_DATABASE;
  if (bytes > limit) return 413U;
  return 200U;
}

#endif
