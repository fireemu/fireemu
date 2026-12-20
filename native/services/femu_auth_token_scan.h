#ifndef FEMU_AUTH_TOKEN_SCAN_H
#define FEMU_AUTH_TOKEN_SCAN_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"
#include "femu_svc_ascii.h"

/* The decisions of Auth's session tokens and signed custom tokens (femu_auth_session.c), over scalars and bytes,
 * proved with PAL. The callers find the dots with `femu_svc_find` and pass the places here. */

/* A compact JWT: `d1` is the first dot, `d2` the first after it and `d3` the first after that, each `len` when there
 * is none. The token has exactly three segments when the first two dots exist and the third does not. */
static inline bool femu_auth_jwt_shape(size_t len, size_t d1, size_t d2, size_t d3)
  _ensures(return == (d1 < len && d2 < len && d3 == len))
{
  if (d1 >= len) return false;
  if (d2 >= len) return false;
  return d3 == len;
}

/* `a` holds exactly the bytes of `b`: a token's algorithm or key id against the one expected. */
static inline bool femu_auth_text_is(_array const uint8_t *a, size_t a_len, _array const uint8_t *b, size_t b_len)
  _requires(a_len <= a._length && b_len <= b._length)
  _ensures(return == (a_len == b_len && _forall(size_t k, k < b_len ==> a[k] == b[k])))
{
  if (a_len != b_len) return false;
  return femu_svc_prefix(a, a_len, b, b_len);
}

/* The first two dots of a compact JWT, each `len` when missing, and whether it has exactly three segments: both dots
 * exist and no dot follows the second. */
static inline bool femu_auth_jwt_dots(_array const uint8_t *p, size_t len, _out size_t *d1, _out size_t *d2)
  _requires(len <= p._length)
  _ensures(*d1 <= len && (*d1 < len ==> p[*d1] == 46) && _forall(size_t k, k < *d1 ==> p[k] != 46))
  _ensures(*d1 == len ==> *d2 == len)
  _ensures(*d1 < len ==> (*d1 < *d2 && *d2 <= len && (*d2 < len ==> p[*d2] == 46) &&
                          _forall(size_t k, (*d1 < k && k < *d2) ==> p[k] != 46)))
  _ensures(return == (*d1 < len && *d2 < len && _forall(size_t k, (*d2 < k && k < len) ==> p[k] != 46)))
{
  *d1 = femu_svc_find(p, 0U, len, 46U);
  *d2 = len;
  if (*d1 == len) return false;
  *d2 = femu_svc_find(p, *d1 + 1U, len, 46U);
  if (*d2 == len) return false;
  size_t d3 = femu_svc_find(p, *d2 + 1U, len, 46U);
  return femu_auth_jwt_shape(len, *d1, *d2, d3);
}

#define FEMU_AUTH_SIGN_REFUSE 0U
#define FEMU_AUTH_SIGN_NONE 1U
#define FEMU_AUTH_SIGN_RS256 2U

/* How a session writes a token: a session configured to sign whose key could not be drawn issues nothing rather
 * than an unsigned token; one with its key signs; one not configured writes `alg: none`. */
static inline uint32_t femu_auth_session_sign_mode(bool configured, bool key_ready)
  _ensures(return == (configured ? (key_ready ? 2 : 0) : 1))
{
  if (!configured) return FEMU_AUTH_SIGN_NONE;
  if (!key_ready) return FEMU_AUTH_SIGN_REFUSE;
  return FEMU_AUTH_SIGN_RS256;
}

#define FEMU_AUTH_SA_NONE 0U
#define FEMU_AUTH_SA_IAM 1U
#define FEMU_AUTH_SA_APPSPOT 2U

/* The domain after the `@` at `at` ends with `iam`. */
#define FEMU_AUTH_SA_IAM_SUFFIX(a, len, at, iam, iam_len) \
  (at < len && len - at - 1 >= iam_len && _forall(size_t k, k < iam_len ==> a[len - iam_len + k] == iam[k]))
/* The domain after the `@` at `at` is `app`. */
#define FEMU_AUTH_SA_APP_DOMAIN(a, len, at, app, app_len) \
  (at < len && len - at - 1 == app_len && _forall(size_t k, k < app_len ==> a[at + 1 + k] == app[k]))

/* Which project a service-account address names (`custom_token.rs`, `service_account_project`), with `at` the place
 * of its `@` (`len` when there is none): IAM for `name@<project><iam>` with a nonempty project, the domain then being
 * judged no further; App Engine for `<project>@<app>` with a nonempty local part; otherwise none. */
static inline uint32_t femu_auth_service_account_kind(_array const uint8_t *a, size_t len, size_t at,
                                                      _array const uint8_t *iam, size_t iam_len,
                                                      _array const uint8_t *app, size_t app_len)
  _requires(len <= a._length && at <= len && iam_len <= iam._length && app_len <= app._length)
  _ensures(return <= 2)
  _ensures(FEMU_AUTH_SA_IAM_SUFFIX(a, len, at, iam, iam_len) ==> return == (len - at - 1 > iam_len ? 1 : 0))
  _ensures((!FEMU_AUTH_SA_IAM_SUFFIX(a, len, at, iam, iam_len) && FEMU_AUTH_SA_APP_DOMAIN(a, len, at, app, app_len))
           ==> return == (at > 0 ? 2 : 0))
  _ensures((!FEMU_AUTH_SA_IAM_SUFFIX(a, len, at, iam, iam_len) && !FEMU_AUTH_SA_APP_DOMAIN(a, len, at, app, app_len))
           ==> return == 0)
{
  if (at >= len) return FEMU_AUTH_SA_NONE;
  size_t domain = len - at - 1U;
  if (domain >= iam_len && femu_svc_prefix(a + (len - iam_len), iam_len, iam, iam_len)) {
    if (domain > iam_len) return FEMU_AUTH_SA_IAM;
    return FEMU_AUTH_SA_NONE;
  }
  if (domain != app_len) return FEMU_AUTH_SA_NONE;
  if (!femu_svc_prefix(a + (at + 1U), app_len, app, app_len)) return FEMU_AUTH_SA_NONE;
  if (at > 0U) return FEMU_AUTH_SA_APPSPOT;
  return FEMU_AUTH_SA_NONE;
}

/* Whether a trusted signer's key is tried on a custom token: a `kid` on both sides picks the key; a key or a token
 * without one is tried. */
static inline bool femu_auth_signer_key_tried(bool token_has_kid, bool key_has_kid, bool kid_equal)
  _ensures(return == (!token_has_kid || !key_has_kid || kid_equal))
{
  if (!token_has_kid) return true;
  if (!key_has_kid) return true;
  return kid_equal;
}

#endif
