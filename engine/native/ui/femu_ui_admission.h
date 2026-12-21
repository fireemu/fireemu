#ifndef FEMU_UI_ADMISSION_H
#define FEMU_UI_ADMISSION_H

#include <stdint.h>
#include <stdbool.h>
#include "pal.h"

#define FEMU_UI_JSON_VALIDATE 1U
#define FEMU_UI_JSON_EMPTY 2U
#define FEMU_UI_JSON_OBJECT 3U

/* Choose rejection, JSON validation, an empty payload or a default object. */
static inline uint32_t femu_ui_json_policy(uint64_t bytes, uint64_t limit, bool get, bool head, bool del)
  _requires(limit > 0)
  _ensures(return == (bytes > limit ? 413 : (bytes != 0 ? 1 : (get || head || del ? 2 : 3))))
{
  if (bytes > limit) return 413U;
  if (bytes != 0) return FEMU_UI_JSON_VALIDATE;
  if (get || head || del) return FEMU_UI_JSON_EMPTY;
  return FEMU_UI_JSON_OBJECT;
}

#define FEMU_UI_BODY_NONE 0U
#define FEMU_UI_BODY_CONFLICT 1U
#define FEMU_UI_BODY_INVALID 2U
#define FEMU_UI_BODY_TEXT 3U
#define FEMU_UI_BODY_BASE64 4U

/* Conflicting fields take priority over type errors. Otherwise select the supplied representation. */
static inline uint32_t femu_ui_body_source(bool plain, bool encoded, bool plain_string, bool encoded_string)
  _requires((!plain_string || plain) && (!encoded_string || encoded))
  _ensures(return == (plain && encoded ? 1 : ((plain && !plain_string) || (encoded && !encoded_string) ? 2 : (plain ? 3 : (encoded ? 4 : 0)))))
{
  if (plain && encoded) return FEMU_UI_BODY_CONFLICT;
  if ((plain && !plain_string) || (encoded && !encoded_string)) return FEMU_UI_BODY_INVALID;
  if (plain) return FEMU_UI_BODY_TEXT;
  if (encoded) return FEMU_UI_BODY_BASE64;
  return FEMU_UI_BODY_NONE;
}

#define FEMU_UI_REQUEST_FIELD_DROP 0U
#define FEMU_UI_REQUEST_FIELD_TASK 1U
#define FEMU_UI_REQUEST_FIELD_HTTP 2U

/* Task headers are JSON members. For HTTP, discard hop headers and fields managed by the transport. */
static inline uint32_t femu_ui_invoke_field(bool task, bool hop, bool listed, bool expect, bool host, bool owner)
  _requires(!(expect && host) && !(owner && (expect || host)))
  _ensures(return == (task ? 1 : (hop || listed ? 0 : (expect || host || owner ? 0 : 2))))
{
  if (task) return FEMU_UI_REQUEST_FIELD_TASK;
  if (hop || listed) return FEMU_UI_REQUEST_FIELD_DROP;
  if (expect || host || owner) return FEMU_UI_REQUEST_FIELD_DROP;
  return FEMU_UI_REQUEST_FIELD_HTTP;
}

/* Reject missing functions before checking whether their trigger supports the requested action. */
static inline uint32_t femu_ui_trigger_status(bool found, bool task, bool queue, bool https, bool callable)
  _requires(!(queue && https) && !(queue && callable) && !(https && callable))
  _ensures(return == (!found ? 404 : (task && !queue ? 400 : (!task && !https && !callable ? 400 : 200))))
{
  if (!found) return 404U;
  if (task && !queue) return 400U;
  if (!task && !https && !callable) return 400U;
  return 200U;
}

#define FEMU_UI_ACCESS_ALLOW 0U
#define FEMU_UI_ACCESS_ORIGIN 1U
#define FEMU_UI_ACCESS_DUPLICATE_HOST 2U
#define FEMU_UI_ACCESS_FOREIGN_HOST 3U

/* Reject preflights and foreign origins before reporting host errors. */
static inline uint32_t femu_ui_access_policy(bool options, uint64_t origins, bool local_origin, uint64_t hosts, bool local_host)
  _requires((!local_origin || origins == 1) && (!local_host || hosts == 1))
  _ensures(return == (options || origins > 1 ? 1 : (origins == 1 && !local_origin ? 1 : (hosts > 1 ? 2 : (hosts == 0 || !local_host ? 3 : 0)))))
{
  if (options || origins > 1) return FEMU_UI_ACCESS_ORIGIN;
  if (origins == 1 && !local_origin) return FEMU_UI_ACCESS_ORIGIN;
  if (hosts > 1) return FEMU_UI_ACCESS_DUPLICATE_HOST;
  if (hosts == 0 || !local_host) return FEMU_UI_ACCESS_FOREIGN_HOST;
  return FEMU_UI_ACCESS_ALLOW;
}

#define FEMU_UI_TARGET_PUBLIC 0U
#define FEMU_UI_TARGET_API 1U

/* Control characters are invalid on every route. Both API root forms require credentials. */
static inline uint32_t femu_ui_target_policy(bool path_control, bool query_control, bool api_root, bool api_child)
  _requires(!(api_root && api_child))
  _ensures(return == (path_control || query_control ? 400 : (api_root || api_child ? 1 : 0)))
{
  if (path_control || query_control) return 400U;
  if (api_root || api_child) return FEMU_UI_TARGET_API;
  return FEMU_UI_TARGET_PUBLIC;
}

#define FEMU_UI_STREAM_FUNCTIONS 1U
#define FEMU_UI_STREAM_FIRESTORE 2U

/* Check the method before stream capacity and select the initial event source. */
static inline uint32_t femu_ui_stream_policy(bool get, uint64_t used, uint64_t capacity, bool functions)
  _requires(used <= capacity)
  _ensures(return == (!get ? 405 : (used == capacity ? 429 : (functions ? 1 : 2))))
{
  if (!get) return 405U;
  if (used == capacity) return 429U;
  if (functions) return FEMU_UI_STREAM_FUNCTIONS;
  return FEMU_UI_STREAM_FIRESTORE;
}

#endif
