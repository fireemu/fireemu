#ifndef FEMU_AUTH_CALLER_RULES_H
#define FEMU_AUTH_CALLER_RULES_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* Strict rejects oversized requests up front. The emulator checks syntax only on end-user routes. */
static inline uint32_t femu_auth_key_preflight(bool strict, bool emulator, bool user_route, size_t length, size_t limit)
  _ensures(return == (strict && length > limit ? 1 : (emulator && user_route ? 2 : 0)))
{
  if (strict && length > limit) return 1U;
  return emulator && user_route ? 2U : 0U;
}

/* The named-session check applies only without a declared default list or an explicit project path. */
static inline bool femu_auth_key_unknown(size_t declared, bool named, bool project)
  _ensures(return == (declared == 0 && named && !project))
{
  return declared == 0U && named && !project;
}

/* A tenant selector defers enforcement to the resolved tenant. */
static inline bool femu_auth_key_unregistered(bool key, bool known, bool tenant)
  _ensures(return == (key && !known && !tenant))
{
  return key && !known && !tenant;
}

/* Strict Identity Toolkit POSTs must report malformed JSON before an unknown project key. */
static inline bool femu_auth_key_check_json(bool strict, bool post, bool identity, size_t length)
  _ensures(return == (strict && post && identity && length > 0))
{
  return strict && post && identity && length > 0U;
}

static inline bool femu_auth_key_required(bool emulator, bool user_route, bool required, bool authorization)
  _ensures(return == (emulator && user_route && required && !authorization))
{
  return emulator && user_route && required && !authorization;
}

/* Distinguish the strict unregistered caller from an emulator requiring a client key. */
static inline uint32_t femu_auth_key_caller(bool strict, bool emulator, bool required, bool authorization, bool user_route, bool key)
  _ensures(return == (authorization || !user_route || key ? 0 : (strict ? 1 : (emulator && required ? 2 : 0))))
{
  if (authorization || !user_route || key) return 0U;
  if (strict) return 1U;
  return emulator && required ? 2U : 0U;
}

/* An uncredentialed admin request distinguishes no key, the cookie method and other project methods. */
static inline uint32_t femu_auth_key_admin(bool strict, bool authorization, bool project, bool unmatched, bool key, bool cookie)
  _ensures(return == (!strict || authorization || (!project && !unmatched) ? 0 : (!key ? 1 : (cookie ? 2 : 3))))
{
  if (!strict || authorization || (!project && !unmatched)) return 0U;
  if (!key) return 1U;
  return cookie ? 2U : 3U;
}

/* Firestore document routes bypass the smaller Auth request limit. */
static inline bool femu_auth_key_documents(size_t count, bool v1, bool projects, bool databases, bool documents)
  _ensures(return == (count >= 6 && v1 && projects && databases && documents))
{
  return count >= 6U && v1 && projects && databases && documents;
}

#endif
