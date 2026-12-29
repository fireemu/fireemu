#ifndef FEMU_CLI_EXEC_SERVICE_RULES_H
#define FEMU_CLI_EXEC_SERVICE_RULES_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

enum { FEMU_EXEC_DISCOVER, FEMU_EXEC_EXPLICIT_CONFIG, FEMU_EXEC_EXPLICIT_FIREBASE, FEMU_EXEC_BUILTIN };
static inline uint32_t femu_exec_config_source(bool config, bool firebase, bool disabled)
  _ensures(return == (config ? 1 : firebase ? 2 : disabled ? 3 : 0))
{
  if (config) return FEMU_EXEC_EXPLICIT_CONFIG;
  if (firebase) return FEMU_EXEC_EXPLICIT_FIREBASE;
  return disabled ? FEMU_EXEC_BUILTIN : FEMU_EXEC_DISCOVER;
}

/* A linked firebase.json is loaded even when the canonical configuration came from discovery. */
enum { FEMU_EXEC_FB_NONE, FEMU_EXEC_FB_DISCOVERED, FEMU_EXEC_FB_LINKED, FEMU_EXEC_FB_FLAG };
static inline uint32_t femu_exec_firebase_source(bool present, bool flag, bool canonical)
  _ensures(return == (!present ? 0 : flag ? 3 : canonical ? 2 : 1))
{
  if (!present) return FEMU_EXEC_FB_NONE;
  if (flag) return FEMU_EXEC_FB_FLAG;
  return canonical ? FEMU_EXEC_FB_LINKED : FEMU_EXEC_FB_DISCOVERED;
}

/* A configured zero disables the service and must not fall through to a lower priority port. */
static inline uint32_t femu_exec_config_port(uint32_t fallback, bool configured, uint32_t config, bool specified, uint32_t firebase)
  _ensures(return == (specified ? firebase : configured ? config : fallback))
{
  if (specified) return firebase;
  return configured ? config : fallback;
}

static inline bool femu_exec_search_functions(bool flag, bool configured, bool firebase_path, bool disabled, bool canonical)
  _ensures(return == (!flag && !configured && !firebase_path && !disabled && !canonical))
{
  if (flag || configured) return false;
  return !firebase_path && !disabled && !canonical;
}

enum { FEMU_EXEC_NO_BASE, FEMU_EXEC_ONE_BASE, FEMU_EXEC_SELECT_BASES };
static inline uint32_t femu_exec_function_bases(bool flag, bool configured, bool firebase)
  _ensures(return == (flag ? 1 : firebase ? 2 : configured ? 1 : 0))
{
  if (!flag && firebase) return FEMU_EXEC_SELECT_BASES;
  return flag || configured ? FEMU_EXEC_ONE_BASE : FEMU_EXEC_NO_BASE;
}

/* --only is authoritative for optional products, even if a port was configured. */
static inline bool femu_exec_optional_product(bool selected, bool named, bool flag, bool config, bool firebase)
  _ensures(return == (selected ? named : flag || config || firebase))
{
  if (selected) return named;
  return flag || config || firebase;
}

static inline bool femu_exec_listener(bool explicit_port, bool zero, uint32_t fallback, bool enabled)
  _ensures(return == (explicit_port ? !zero : enabled && fallback != 0))
{
  if (explicit_port) return !zero;
  return enabled && fallback != 0U;
}

enum { FEMU_EXEC_SHOW_REASON, FEMU_EXEC_CLEAR_REASON, FEMU_EXEC_HOSTING_ERROR, FEMU_EXEC_NOT_SELECTED };
static inline uint32_t femu_exec_reason(bool started, bool requested_hosting, bool filtered, bool dependent, bool included_appcheck)
  _ensures(return == (started ? 1 : requested_hosting ? 2 : filtered && !dependent && !included_appcheck ? 3 : 0))
{
  if (started) return FEMU_EXEC_CLEAR_REASON;
  if (requested_hosting) return FEMU_EXEC_HOSTING_ERROR;
  if (filtered && !dependent && !included_appcheck) return FEMU_EXEC_NOT_SELECTED;
  return FEMU_EXEC_SHOW_REASON;
}

enum { FEMU_EXEC_ADDRESS, FEMU_EXEC_SKIP_ADDRESS, FEMU_EXEC_DYNAMIC_ADDRESS };
static inline uint32_t femu_exec_address_mode(bool shared, bool auxiliary, bool ui, bool started, uint32_t port)
  _ensures(return == (shared || (auxiliary && !started) ? 1 : started && port == 0 && (!auxiliary || ui) ? 2 : 0))
{
  if (shared || (auxiliary && !started)) return FEMU_EXEC_SKIP_ADDRESS;
  if (started && !port && (!auxiliary || ui)) return FEMU_EXEC_DYNAMIC_ADDRESS;
  return FEMU_EXEC_ADDRESS;
}

/* Keep environment values intact outside the authority. Only the first scheme delimiter starts the authority. */
#define FEMU_EXEC_SCHEME(s, i) ((s)[i] == 58 && (s)[(i) + 1] == 47 && (s)[(i) + 2] == 47)
static inline size_t femu_exec_authority_start(_array const uint8_t *s, size_t n)
  _requires(n <= s._length)
  _ensures(return <= n)
  _ensures(return > 0 ==> return >= 3 && FEMU_EXEC_SCHEME(s, return - 3))
  _ensures(_forall(size_t j, ((_specint)j + 3 <= (_specint)n && (return == 0 || (_specint)j + 3 < (_specint)return)) ==> !FEMU_EXEC_SCHEME(s, j)))
{
  size_t i = 0U;
  while (n - i >= 3U)
    _invariant(i <= n && n <= s._length)
    _invariant(_forall(size_t j, j < i ==> (_specint)j + 3 <= (_specint)n && !FEMU_EXEC_SCHEME(s, j)))
    _decreases(n - i)
  {
    if (FEMU_EXEC_SCHEME(s, i)) return i + 3U;
    i++;
  }
  return 0U;
}

#define FEMU_EXEC_AUTHORITY_BYTE(c) ((c) != 47 && (c) != 63 && (c) != 35)
static inline size_t femu_exec_authority_end(_array const uint8_t *s, size_t start, size_t n)
  _requires(start <= n && n <= s._length)
  _ensures(start <= return && return <= n)
  _ensures(return == n || !FEMU_EXEC_AUTHORITY_BYTE(s[return]))
  _ensures(_forall(size_t j, (start <= j && j < return) ==> FEMU_EXEC_AUTHORITY_BYTE(s[j])))
{
  size_t pos = start;
  while (pos < n)
    _invariant(start <= pos && pos <= n && n <= s._length)
    _invariant(_forall(size_t j, (start <= j && j < pos) ==> FEMU_EXEC_AUTHORITY_BYTE(s[j])))
    _decreases(n - pos)
  {
    if (!FEMU_EXEC_AUTHORITY_BYTE(s[pos])) return pos;
    pos++;
  }
  return pos;
}

/* When the Hub is best-effort, defer the warning until the ready file shows which listener was bound. */
enum { FEMU_EXEC_INHERIT, FEMU_EXEC_DENY, FEMU_EXEC_WARN };
static inline uint32_t femu_exec_inherited(bool refused, bool started, bool plan, bool hub, bool allowed)
  _ensures(return == (refused ? 1 : !allowed && (!started || (!plan && hub)) ? 2 : 0))
{
  if (refused) return FEMU_EXEC_DENY;
  if (allowed) return FEMU_EXEC_INHERIT;
  return !started || (!plan && hub) ? FEMU_EXEC_WARN : FEMU_EXEC_INHERIT;
}

enum { FEMU_EXEC_KEEP, FEMU_EXEC_INSTALL, FEMU_EXEC_REFUSED, FEMU_EXEC_UNBOUND };
static inline uint32_t femu_exec_install_rule(bool present, bool deny, bool inherited, bool allowed, bool quiet, bool started)
  _ensures(return == (present ? 1 : !inherited || allowed ? 0 : deny ? 2 : !quiet && started ? 3 : 0))
{
  if (present) return FEMU_EXEC_INSTALL;
  if (!inherited || allowed) return FEMU_EXEC_KEEP;
  if (deny) return FEMU_EXEC_REFUSED;
  return !quiet && started ? FEMU_EXEC_UNBOUND : FEMU_EXEC_KEEP;
}

/* Firestore names have a fixed display order but a reversed order as JSON object keys. */
static inline size_t femu_exec_route_index(size_t index, size_t count, bool firestore)
  _requires(index < count)
  _ensures(return < count && return == (firestore && count >= 2 && index < 2 ? 1 - index : index))
{
  return firestore && count >= 2 && index < 2U ? 1U - index : index;
}

enum { FEMU_EXEC_HOST, FEMU_EXEC_HTTP, FEMU_EXEC_JWKS, FEMU_EXEC_CONTROL };
static inline uint32_t femu_exec_route_format(bool jwks, bool storage, bool eventarc, bool auth, bool dynamic)
  _ensures(return == (jwks ? (!auth || dynamic ? 3 : 2) : storage || eventarc ? 1 : 0))
{
  if (jwks) return !auth || dynamic ? FEMU_EXEC_CONTROL : FEMU_EXEC_JWKS;
  return storage || eventarc ? FEMU_EXEC_HTTP : FEMU_EXEC_HOST;
}

/* JSON reports denials separately. Text includes a denial in the explanation of each inherited value. */
enum { FEMU_EXEC_KEPT, FEMU_EXEC_REPLACED, FEMU_EXEC_ALLOWED, FEMU_EXEC_BLOCKED };
static inline uint32_t femu_exec_disposition(bool json, bool replaced, bool allowed, bool denied)
  _ensures(return == (replaced ? 1 : allowed ? 2 : !json && denied ? 3 : 0))
{
  if (replaced) return FEMU_EXEC_REPLACED;
  if (allowed) return FEMU_EXEC_ALLOWED;
  return !json && denied ? FEMU_EXEC_BLOCKED : FEMU_EXEC_KEPT;
}

#endif
