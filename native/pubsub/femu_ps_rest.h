#ifndef FEMU_PS_REST_H
#define FEMU_PS_REST_H

/* The Pub/Sub REST surface (reference `fireemu-adapter-pubsub/src/rest.rs`, and `authentication.rs` for the HTTP/1
 * half): `/v1/projects/{p}/topics|subscriptions|snapshots/...` transcoded by hand onto the same service the gRPC
 * methods use. Each request is answered whole; nothing here touches a socket, so the handler can be driven directly.
 *
 * The answer is JSON in the profile's layout (femu_ps_rest_json.h) with `application/json; charset=UTF-8`, except a
 * strict `GET` of a route the surface does not know, which answers production's HTML 404 page. */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "femu_ps_error.h"
#include "femu_ps_service.h"
#include "femu_slice.h"
#include "femu_wire.h"

/* The body bound (rest.rs `MAX_JSON_BYTES`, `MAX_MESSAGE_BYTES`). */
#define FEMU_PS_MAX_MESSAGE_BYTES (10U * 1024U * 1024U)
#define FEMU_PS_REST_MAX_JSON_BYTES (FEMU_PS_MAX_MESSAGE_BYTES + 1024U * 1024U)

typedef struct {
  femu_slice_t method;
  femu_slice_t path;  /* raw, before `?` */
  femu_slice_t query; /* raw, after `?` (empty when absent) */
  const femu_http_header_t *headers;
  size_t header_count;
  femu_slice_t body;
  bool neg_cached_404;
  femu_slice_t neg_resource_id;
} femu_ps_rest_request_t;

typedef struct {
  uint16_t status;
  const char *content_type;
  femu_ps_buf_t body;
  /* A strict unary pull that found nothing and may wait (`pull_unary`): the caller may answer `body` now, or run the
   * request again later (every 25 ms, for at most 20 s from its arrival) until it delivers. */
  bool may_wait;
} femu_ps_rest_reply_t;

void femu_ps_rest_reply_init(femu_ps_rest_reply_t *reply);
void femu_ps_rest_reply_free(femu_ps_rest_reply_t *reply);

/* Authentication (authentication.rs `admission`) and then the request. Always fills `reply` (a failed allocation
 * answers 500 with an empty body). */
void femu_ps_rest_handle(femu_ps_service_t *svc, const femu_ps_rest_request_t *request, femu_ps_reading_t at,
                         femu_ps_rest_reply_t *reply);

/* --- Authentication, shared with gRPC --- */

typedef enum {
  FEMU_PS_AUTH_ACCEPTED = 0,
  FEMU_PS_AUTH_MISSING, /* strict with a configured token and no credential: PERMISSION_DENIED */
  FEMU_PS_AUTH_INVALID  /* strict with a credential that is not the configured token: UNAUTHENTICATED */
} femu_ps_auth_t;

/* `admission`: `authorization` holds every `Authorization` value, `api_key` says whether `x-goog-api-key` was sent,
 * `query` is the raw query (its `access_token` and `key` parameters count as credentials). */
femu_ps_auth_t femu_ps_authenticate(const femu_ps_service_t *svc, const femu_slice_t *authorization,
                                    size_t authorization_count, bool api_key, femu_slice_t query);

#define FEMU_PS_INVALID_CREDENTIAL_MESSAGE                                                                          \
  "Request had invalid authentication credentials. Expected OAuth 2 access token, login cookie or other valid "     \
  "authentication credential. See https://developers.google.com/identity/sign-in/web/devconsole-project."
#define FEMU_PS_MISSING_CREDENTIAL_MESSAGE                                                                          \
  "Method doesn't allow unregistered callers (callers without established identity). Please use API Key or other " \
  "form of API consumer identity to call this API."

/* `decode_query`: percent-decodes (`+` is a space); false when an escape is malformed or the result is not UTF-8.
 * The bytes go to `arena`. */
bool femu_ps_decode_query(femu_arena_t *arena, femu_slice_t raw, femu_slice_t *out);

#endif
