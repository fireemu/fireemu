#ifndef FEMU_UI_ROUTING_H
#define FEMU_UI_ROUTING_H

#include <stdint.h>
#include <stdbool.h>
#include "pal.h"

#define FEMU_UI_PAGE_CONFIG 1U
#define FEMU_UI_PAGE_API 2U
#define FEMU_UI_PAGE_ASSET 3U

/* Route the guarded request. A non-reading verb at the root falls through to 404. */
static inline uint32_t femu_ui_page_route(bool get, bool head, bool root, bool config, bool api, bool ui, bool favicon)
  _requires(!(get && head))
  _ensures(return == (favicon && (get || head) ? 204 : root && (get || head) ? 302 : (config && !get ? 405 : (config ? 1 : (api ? 2 : (ui && (get || head) ? 3 : (ui ? 405 : 404)))))))
{
  if (favicon && (get || head)) return 204U;
  if (root && (get || head)) return 302U;
  if (config && !get) return 405U;
  if (config) return FEMU_UI_PAGE_CONFIG;
  if (api) return FEMU_UI_PAGE_API;
  if (ui && (get || head)) return FEMU_UI_PAGE_ASSET;
  if (ui) return 405U;
  return 404U;
}

/* Return the consumed prefix for a service using a private transport, or zero for other APIs. */
static inline uint32_t femu_ui_service_prefix(bool database, bool pubsub, bool remote)
  _requires(!(database && pubsub) && !(remote && (database || pubsub)))
  _ensures(return == (database ? 9 : (pubsub ? 7 : (remote ? 12 : 0))))
{
  if (database) return 9U;
  if (pubsub) return 7U;
  if (remote) return 12U;
  return 0U;
}

/* Return the consumed prefix for a data port, including its trailing slash. */
static inline uint32_t femu_ui_data_prefix(bool firestore, bool auth, bool storage)
  _requires(!(firestore && auth) && !(storage && (firestore || auth)))
  _ensures(return == (firestore ? 10 : (auth ? 5 : (storage ? 8 : 0))))
{
  if (firestore) return 10U;
  if (auth) return 5U;
  if (storage) return 8U;
  return 0U;
}

/* Return the consumed administrative prefix or an HTTP refusal for hosting and unknown APIs. */
static inline uint32_t femu_ui_admin_prefix(bool hosting, bool get, bool appcheck, bool control)
  _requires(!(appcheck && control) && !(hosting && (appcheck || control)))
  _ensures(return == (hosting && !get ? 405 : (hosting ? 200 : (appcheck ? 9 : (control ? 8 : 404)))))
{
  if (hosting && !get) return 405U;
  if (hosting) return 200U;
  if (appcheck) return 9U;
  if (control) return 8U;
  return 404U;
}

#define FEMU_UI_FUNCTIONS_UNKNOWN 0U
#define FEMU_UI_FUNCTIONS_INVENTORY 1U
#define FEMU_UI_FUNCTIONS_LOGS 2U
#define FEMU_UI_FUNCTIONS_ALERTS 3U
#define FEMU_UI_FUNCTIONS_INVOKE 4U
#define FEMU_UI_FUNCTIONS_ENQUEUE 5U

/* Recognize the inventory, log stream, alerts and action endpoints. */
static inline uint32_t femu_ui_functions_route(bool inventory, bool logs, bool alerts, bool prefix, bool invoke, bool enqueue)
  _requires(!(invoke && enqueue))
  _ensures(return == (inventory ? 1 : (logs ? 2 : (alerts ? 3 : (prefix && invoke ? 4 : (prefix && enqueue ? 5 : 0))))))
{
  if (inventory) return FEMU_UI_FUNCTIONS_INVENTORY;
  if (logs) return FEMU_UI_FUNCTIONS_LOGS;
  if (alerts) return FEMU_UI_FUNCTIONS_ALERTS;
  if (prefix && invoke) return FEMU_UI_FUNCTIONS_INVOKE;
  if (prefix && enqueue) return FEMU_UI_FUNCTIONS_ENQUEUE;
  return FEMU_UI_FUNCTIONS_UNKNOWN;
}

#define FEMU_UI_APPCHECK_EMPTY 1U
#define FEMU_UI_APPCHECK_SUMMARY 2U
#define FEMU_UI_APPCHECK_DISABLED 3U

/* Configuration remains readable when App Check is disabled. Project operations require a live service. */
static inline uint32_t femu_ui_appcheck_route(bool config, bool get, bool project, bool served)
  _requires(!(config && project))
  _ensures(return == (config && !get ? 405 : (config && !served ? 1 : (config ? 2 : (!project ? 404 : (!served ? 3 : 200))))))
{
  if (config && !get) return 405U;
  if (config && !served) return FEMU_UI_APPCHECK_EMPTY;
  if (config) return FEMU_UI_APPCHECK_SUMMARY;
  if (!project) return 404U;
  if (!served) return FEMU_UI_APPCHECK_DISABLED;
  return 200U;
}

/* Select metadata, upload or download handling after the bucket listing has been handled. */
static inline uint32_t femu_ui_storage_route(bool normal, bool upload, bool download)
  _requires(!(normal && upload) && !(download && (normal || upload)))
  _ensures(return == (download ? 7 : (normal || upload ? 6 : 404)))
{
  if (download) return 7U;
  if (normal || upload) return 6U;
  return 404U;
}

#define FEMU_UI_AUTH_MINT 1U
#define FEMU_UI_AUTH_CONTROL 2U
#define FEMU_UI_AUTH_DATA 3U

/* Only project namespaces are exposed. The local mint endpoint takes priority over the listener choice. */
static inline uint32_t femu_ui_auth_route(bool emulator, bool toolkit, bool mint, bool control)
  _requires(!(emulator && toolkit))
  _ensures(return == (!emulator && !toolkit ? 404 : (emulator && mint ? 1 : (control ? 2 : 3))))
{
  if (!emulator && !toolkit) return 404U;
  if (emulator && mint) return FEMU_UI_AUTH_MINT;
  if (control) return FEMU_UI_AUTH_CONTROL;
  return FEMU_UI_AUTH_DATA;
}

#endif
