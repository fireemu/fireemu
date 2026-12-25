#ifndef FEMU_AUTH_KEYS_H
#define FEMU_AUTH_KEYS_H
#include <stdbool.h>
#include <stddef.h>
#include "pal.h"

/* Number of bytes (ready JSON) or entries (worker environment) to publish. */
static inline size_t femu_auth_jwks_extent(bool signs, size_t extent)
  _ensures(return == (signs ? extent : 0))
{
  return signs ? extent : 0U;
}

/* RFC 7468 wraps the base64 body at 64 characters. */
static inline size_t femu_auth_pem_line(size_t remaining)
  _ensures(return == (remaining < 64 ? remaining : 64))
{
  return remaining < 64U ? remaining : 64U;
}
static inline bool femu_auth_cert_route(bool signs, bool token, bool hosted_token, bool legacy, bool hosted_legacy, bool session, bool hosted_session, bool encoded, bool hosted_encoded)
  _ensures(return == (token || hosted_token || encoded || hosted_encoded || (signs && (legacy || hosted_legacy || session || hosted_session))))
{
  return token || hosted_token || encoded || hosted_encoded || (signs && (legacy || hosted_legacy || session || hosted_session));
}
#endif
