#ifndef FEMU_AUTH_TENANT_SELECTION_H
#define FEMU_AUTH_TENANT_SELECTION_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

#define FEMU_TN_DEFER 0U
#define FEMU_TN_IDP_ROUTE 1U
#define FEMU_TN_SAML_ROUTE 2U
#define FEMU_TN_HIDE_ADMIN 3U
#define FEMU_TN_REQUIRE_OWNER 4U

/* The emulator accepts only a tenant path without admin. In strict mode an unauthorized caller stays on the original route. */
static inline uint8_t femu_tn_provider_admission(bool emulator, bool strict, bool saml, bool tenant, bool admin, bool owner)
  _ensures(return == (emulator ? (!tenant ? 0 : (admin ? 3 : (!owner ? 4 : 1))) : (!strict || !owner ? 0 : (saml ? 2 : 1))))
{
  if (emulator) {
    if (!tenant) return FEMU_TN_DEFER;
    if (admin) return FEMU_TN_HIDE_ADMIN;
    return owner ? FEMU_TN_IDP_ROUTE : FEMU_TN_REQUIRE_OWNER;
  }
  if (!strict || !owner) return FEMU_TN_DEFER;
  return saml ? FEMU_TN_SAML_ROUTE : FEMU_TN_IDP_ROUTE;
}

#define FEMU_TN_SAML_PROJECT 0U
#define FEMU_TN_SAML_PATH 1U
#define FEMU_TN_SAML_QUERY 2U
#define FEMU_TN_SAML_MISMATCH 3U

/* A matching query never hides the tenant segment of an explicitly scoped path. */
static inline uint8_t femu_tn_saml_selector(bool path, bool query, bool same)
  _ensures(return == (path ? (query && !same ? 3 : 1) : (query ? 2 : 0)))
{
  if (path && query && !same) return FEMU_TN_SAML_MISMATCH;
  if (path) return FEMU_TN_SAML_PATH;
  return query ? FEMU_TN_SAML_QUERY : FEMU_TN_SAML_PROJECT;
}

/* A string-valued body selector requires a matching target. Only a verified token with an audience can contradict a query tenant. */
static inline bool femu_tn_saml_body_conflict(bool text, bool target, bool matches)
  _ensures(return == (text && (!target || !matches)))
{
  return text && (!target || !matches);
}

static inline bool femu_tn_signed_conflict(bool decoded, bool audience, bool same)
  _ensures(return == (decoded && audience && !same))
{
  return decoded && audience && !same;
}

#define FEMU_TN_SAML_PASS 0U
#define FEMU_TN_SAML_INSTALL 1U
#define FEMU_TN_SAML_OOM 2U
#define FEMU_TN_SAML_CONFIG_MISSING 3U
#define FEMU_TN_SAML_TENANT_MISSING 4U
#define FEMU_TN_SAML_BAD_PROJECT 5U
#define FEMU_TN_SAML_BAD_METHOD 6U

/* Tenant existence precedes method refusal. An unscoped matched request leaves project validation to the configuration route. */
static inline uint8_t femu_tn_saml_resolution(bool target, bool project, bool loaded, bool failed, bool matched)
  _ensures(return == (target && (!project || !loaded) ? (failed ? 2 : (matched ? 3 : 4)) :
                      (!matched ? (!project ? 5 : 6) : (target ? 1 : 0))))
  _ensures(return == 1 ==> target && project && loaded && matched)
{
  if (target && (!project || !loaded)) {
    if (failed) return FEMU_TN_SAML_OOM;
    return matched ? FEMU_TN_SAML_CONFIG_MISSING : FEMU_TN_SAML_TENANT_MISSING;
  }
  if (!matched) return project ? FEMU_TN_SAML_BAD_METHOD : FEMU_TN_SAML_BAD_PROJECT;
  return target ? FEMU_TN_SAML_INSTALL : FEMU_TN_SAML_PASS;
}

/* The project accepts an unscoped refresh, but never a malformed tenant prefix. */
static inline bool femu_tn_refresh_marker(_array const uint8_t *s, size_t n)
  _requires(n <= s._length)
  _ensures(return == (n >= 2 && s[0] == 116 && s[1] == 46))
{
  return n >= 2U && s[0] == 116U && s[1] == 46U;
}

#define FEMU_TN_REFRESH_INVALID 0U
#define FEMU_TN_REFRESH_ORIGINAL 1U
#define FEMU_TN_REFRESH_INNER 2U
static inline uint8_t femu_tn_refresh_part(bool active, bool parsed, bool marker, uint64_t token, uint64_t live, bool same)
  _ensures(return == (!active ? (parsed || marker ? 0 : 1) : (parsed && token == live && same ? 2 : 0)))
{
  if (!active) return parsed || marker ? FEMU_TN_REFRESH_INVALID : FEMU_TN_REFRESH_ORIGINAL;
  if (!parsed || token != live || !same) return FEMU_TN_REFRESH_INVALID;
  return FEMU_TN_REFRESH_INNER;
}

#define FEMU_TN_REFRESH_UNKNOWN 0U
#define FEMU_TN_REFRESH_LIVE 1U
#define FEMU_TN_REFRESH_DELETED 2U
#define FEMU_TN_REFRESH_VERIFY 3U

/* A live incarnation takes precedence. A tombstone must match the exact generation before the deletion error is eligible. */
static inline uint8_t femu_tn_refresh_scope(uint64_t token, bool live, uint64_t current, bool deleted, uint64_t gone, bool strict)
  _ensures(return == (live && token == current ? 1 : (!deleted || token != gone ? 0 : (strict ? 3 : 2))))
{
  if (live && token == current) return FEMU_TN_REFRESH_LIVE;
  if (!deleted || token != gone) return FEMU_TN_REFRESH_UNKNOWN;
  return strict ? FEMU_TN_REFRESH_VERIFY : FEMU_TN_REFRESH_DELETED;
}

#define FEMU_TN_KEEP_PROJECT 0U
#define FEMU_TN_USE_BODY 1U
#define FEMU_TN_USE_TOKEN 2U
#define FEMU_TN_USE_PATH 3U
#define FEMU_TN_TOKEN_MISMATCH 4U

/* A body takes precedence over the path when comparing the requested tenant with an ID token. */
static inline uint8_t femu_tn_named_target(bool body, bool path, bool token, bool body_matches, bool path_matches)
  _ensures(return == (body ? (token && !body_matches ? 4 : 1) :
                      (path ? (token && !path_matches ? 4 : 3) : (token ? 2 : 0))))
{
  if (body) return token && !body_matches ? FEMU_TN_TOKEN_MISMATCH : FEMU_TN_USE_BODY;
  if (path) return token && !path_matches ? FEMU_TN_TOKEN_MISMATCH : FEMU_TN_USE_PATH;
  return token ? FEMU_TN_USE_TOKEN : FEMU_TN_KEEP_PROJECT;
}

#define FEMU_TN_NAMED_MISSING 1U
#define FEMU_TN_PATH_MISMATCH 2U

/* Check existence before comparing IDs. Only a strict administrative create may name another existing tenant in the body. */
static inline uint8_t femu_tn_path_check(bool strict, bool body, bool live, bool same, bool creating)
  _ensures(return == (strict && body && !live ? 1 : (body && !same && !(strict && creating) ? 2 : 0)))
{
  if (strict && body && !live) return FEMU_TN_NAMED_MISSING;
  if (body && !same && !(strict && creating)) return FEMU_TN_PATH_MISMATCH;
  return 0U;
}

/* Strict import stays project-scoped and session cookies follow the ID token. Other Admin account operations honor the body. */
static inline uint8_t femu_tn_admin_target(bool strict, bool importing, bool cookie, bool official, bool body, bool token)
  _ensures(return == (!official ? 0 : (strict && cookie ? (token ? 2 : 0) :
                      (strict && importing ? 0 : (body ? 1 : (!strict && token ? 2 : 0))))))
{
  if (!official) return FEMU_TN_KEEP_PROJECT;
  if (strict && cookie) return token ? FEMU_TN_USE_TOKEN : FEMU_TN_KEEP_PROJECT;
  if (strict && importing) return FEMU_TN_KEEP_PROJECT;
  if (body) return FEMU_TN_USE_BODY;
  return !strict && token ? FEMU_TN_USE_TOKEN : FEMU_TN_KEEP_PROJECT;
}

#define FEMU_TN_DOWNLOAD_SKIP 0U
#define FEMU_TN_DOWNLOAD_READ 1U
#define FEMU_TN_DOWNLOAD_INVALID 2U
#define FEMU_TN_DOWNLOAD_MISMATCH 3U

/* An authorized account download names at most one tenant. A query with unread pairs or a repeated tenantId is ambiguous.
 * A single tenantId, even an empty one, must agree with the body and the path when they name a tenant too. */
static inline uint8_t femu_tn_download_check(bool download, size_t parsed, size_t pairs, bool repeated, bool query,
                                             bool body, bool body_same, bool path, bool path_same)
  _ensures(return == (!download ? 0 : (pairs > parsed || repeated ? 2 :
                      (query && ((body && !body_same) || (path && !path_same)) ? 3 : 1))))
{
  if (!download) return FEMU_TN_DOWNLOAD_SKIP;
  if (pairs > parsed || repeated) return FEMU_TN_DOWNLOAD_INVALID;
  if (query && ((body && !body_same) || (path && !path_same))) return FEMU_TN_DOWNLOAD_MISMATCH;
  return FEMU_TN_DOWNLOAD_READ;
}

#define FEMU_TN_MISSING_CREATE 0U
#define FEMU_TN_MISSING_NOT_FOUND 1U
#define FEMU_TN_MISSING_EXPLAIN 2U

#define FEMU_TN_MISSING_BAD_TOKEN 3U
#define FEMU_TN_MISSING_BAD_KEY 4U

/* 指定IDはリセット・復元後も作成できる。明示削除、拒否されたAPIキー、IDトークンからの作成は拒否する。 */
static inline uint8_t femu_tn_missing(bool strict, uint8_t route, bool deleted, bool valid, bool owner,
                                      bool credential, bool refused, bool token)
  _ensures(return == (strict ? (route == 2 ? 1 : 2) :
                      deleted ? (route == 1 || route == 2 ? 1 : 2) :
                      refused ? 4 : token ? 3 :
                      (valid && (route == 2 || (credential && (route == 3 || route == 6)) ||
                       (owner && (route == 1 || route == 4))) ? 0 : (route == 1 || route == 2 ? 1 : 2))))
  _ensures(return == 0 ==> !strict && !deleted && valid && !refused && !token && route != 5)
{
  if (strict) return route == 2U ? FEMU_TN_MISSING_NOT_FOUND : FEMU_TN_MISSING_EXPLAIN;
  if (!deleted) {
    if (refused) return FEMU_TN_MISSING_BAD_KEY;
    if (token) return FEMU_TN_MISSING_BAD_TOKEN;
    if (valid && (route == 2U || (credential && (route == 3U || route == 6U)) ||
                  (owner && (route == 1U || route == 4U)))) return FEMU_TN_MISSING_CREATE;
  }
  return route == 1U || route == 2U ? FEMU_TN_MISSING_NOT_FOUND : FEMU_TN_MISSING_EXPLAIN;
}

#endif
