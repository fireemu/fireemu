#ifndef FEMU_CLI_LAUNCH_H
#define FEMU_CLI_LAUNCH_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* The first command pass skips required values even when they look like flags. Optional arguments stop at a flag. */
static inline int cli_value_position(int current, int argc, bool optional, bool next_is_flag)
  _requires(current >= 2 && current < argc)
  _ensures(return >= current && return < argc)
  _ensures(return == (argc - current > 1 && !(optional && next_is_flag) ? current + 1 : current))
{
  if (argc - current == 1 || (optional && next_is_flag)) return current;
  return current + 1;
}

static inline bool cli_project_discovered(bool canonical, bool firebase, bool disabled, bool found, bool firebase_flag)
  _ensures(return == ((!canonical && !firebase && !disabled) || (found && !firebase_flag)))
{
  if (found && !firebase_flag) return true;
  return !canonical && !firebase && !disabled;
}

static inline bool cli_start_database(bool selected, bool named, bool configured, bool declared, bool flag)
  _ensures(return == (selected ? named : configured || declared || flag))
{
  return selected ? named : configured || declared || flag;
}

#define CLI_SELECTION_NORMAL 0U
#define CLI_SELECTION_AUTH 1U
#define CLI_SELECTION_APPCHECK 2U

/* Any named product disables both special cases. Hosting additionally rules out the extended App Check clock. */
static inline uint32_t cli_exclusive_mode(bool given, bool auth, bool appcheck, bool hosting,
                                          _array const bool *named, size_t n)
  _requires(n <= named._length)
  _requires(!auth || !appcheck)
  _ensures(return <= 2)
  _ensures((return == 1) == (given && auth && _forall(size_t k, k < n ==> !named[k])))
  _ensures((return == 2) == (given && appcheck && !hosting && _forall(size_t k, k < n ==> !named[k])))
{
  if (!given) return CLI_SELECTION_NORMAL;
  size_t i = 0U;
  while (i < n)
    _invariant(i <= n && n <= named._length)
    _invariant(_forall(size_t k, k < i ==> !named[k]))
    _decreases(n - i)
  {
    if (named[i]) return CLI_SELECTION_NORMAL;
    i++;
  }
  if (auth) return CLI_SELECTION_AUTH;
  return appcheck && !hosting ? CLI_SELECTION_APPCHECK : CLI_SELECTION_NORMAL;
}

#define CLI_FUNCTIONS_OFF 0U
#define CLI_FUNCTIONS_DIRECTORY 1U
#define CLI_FUNCTIONS_DISCOVER 2U
#define CLI_FUNCTIONS_DECLARED 3U

/* A source explicitly supplied on the command line overrides the Firebase codebase selection. */
static inline uint32_t cli_functions_source(bool selected, bool directory, bool firebase, bool disabled,
                                            bool declared, bool from_firebase)
  _ensures(return == (!selected ? 0 : (!directory && !firebase && !disabled) ? 2 :
                      (declared && (!directory || from_firebase)) ? 3 : 1))
  _ensures((return == 2) == (selected && !directory && !firebase && !disabled))
{
  if (!selected) return CLI_FUNCTIONS_OFF;
  if (!directory && !firebase && !disabled) return CLI_FUNCTIONS_DISCOVER;
  if (declared && (!directory || from_firebase)) return CLI_FUNCTIONS_DECLARED;
  return CLI_FUNCTIONS_DIRECTORY;
}

#define CLI_CODEBASE_OK 0U
#define CLI_CODEBASE_REJECT 1U
#define CLI_CODEBASE_DEBUG_PORT 2U

static inline uint32_t cli_codebase_result(bool accepted, size_t count, uint16_t port)
  _ensures(return == (count > 1 && port != 0 ? 2 : accepted ? 0 : 1))
  _ensures((return == 0) == (accepted && (count <= 1 || port == 0)))
{
  if (count > 1U && port) return CLI_CODEBASE_DEBUG_PORT;
  return accepted ? CLI_CODEBASE_OK : CLI_CODEBASE_REJECT;
}

static inline bool cli_support_port_pinned(bool flag, bool canonical, bool configured, bool firebase, bool overlay)
  _ensures(return == (flag || (canonical && configured) || (firebase && overlay)))
{
  return flag || (canonical && configured) || (firebase && overlay);
}

/* Both a CLI zero and a configured zero override the default. */
static inline uint16_t cli_launch_port(uint16_t fallback, bool configured, uint16_t canonical,
                                       bool overlay, uint16_t firebase, bool flag, uint16_t requested)
  _ensures(return == (flag ? requested : overlay ? firebase : configured ? canonical : fallback))
{
  if (flag) return requested;
  if (overlay) return firebase;
  return configured ? canonical : fallback;
}

#define CLI_UI_DISABLED 0U
#define CLI_UI_DEFAULT 1U
#define CLI_UI_EXPLICIT 2U

/* An explicit UI declaration pins even the inherited port unless the UI is disabled. */
static inline uint32_t cli_ui_listener(uint16_t port, bool canonical, bool firebase, bool has_enabled, bool enabled)
  _ensures(return == (port == 0 || (firebase && has_enabled && !enabled) ? 0 : canonical || firebase ? 2 : 1))
  _ensures((return == 1) == (port != 0 && !canonical && !firebase))
{
  if (!port || (firebase && has_enabled && !enabled)) return CLI_UI_DISABLED;
  return canonical || firebase ? CLI_UI_EXPLICIT : CLI_UI_DEFAULT;
}

static inline uint32_t cli_export_sections(bool auth, bool firestore, bool storage, bool database)
  _ensures(return == (auth ? 1 : 0) + (firestore ? 2 : 0) + (storage ? 4 : 0) + (database ? 8 : 0))
  _ensures(return <= 15)
{
  uint32_t sections = auth ? 1U : 0U;
  if (firestore) sections += 2U;
  if (storage) sections += 4U;
  if (database) sections += 8U;
  return sections;
}

/* Preserve the server's error on shutdown. An index failure does not cancel a requested export after a clean stop. */
static inline int cli_shutdown_status(int server, bool indexes_ok, bool export_ok)
  _ensures(return == (server != 0 ? server : indexes_ok && export_ok ? 0 : 1))
{
  if (server) return server;
  return indexes_ok && export_ok ? 0 : 1;
}

/* Return a relative display path after skipping complete "./" components. */
static inline size_t cli_export_prefix(_array const char *path, size_t len)
  _requires(len <= path._length)
  _ensures(return <= len && return % 2 == 0)
  _ensures(_forall(size_t k, k < return ==> path[k] == (k % 2 == 0 ? 46 : 47)))
  _ensures(len - return >= 2 ==> path[return] != 46 || path[return + 1] != 47)
{
  size_t i = 0U;
  while (len - i >= 2U)
    _invariant(i <= len && len <= path._length && i % 2 == 0)
    _invariant(_forall(size_t k, k < i ==> path[k] == (k % 2 == 0 ? 46 : 47)))
    _decreases(len - i)
  {
    if (path[i] != '.' || path[i + 1U] != '/') return i;
    i += 2U;
  }
  return i;
}

#endif
