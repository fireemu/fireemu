#ifndef FEMU_AUTH_VIEW_H
#define FEMU_AUTH_VIEW_H

/* What the surfaces outside Auth may read of Auth's state while they judge an ID token (Firestore and Cloud Storage,
 * through `femu_bearer.h`): whether a tenant exists, whether an account exists and is disabled, whether a token names
 * the session epoch it was issued in, and the session's signing key. Nothing here writes to the Auth store, and
 * nothing returns key material, a password hash or a token.
 *
 * The tenants live in the project's Auth store (`femu_auth_tenant.c`: `tenant/<id>`, `tgone/<id>` and the tenant's
 * own keys under `tn/<id>/`), so every answer is read from the store as it is at the call: a deletion, a reset or a
 * restore that finished before the call is seen, and none can run during it (the services are single-threaded). */

#include "femu_services.h"

/* A tenant ID as the project's store knows it. */
typedef enum {
  FEMU_AUTH_VIEW_TENANT_UNKNOWN = 0, /* never made, removed by a reset or a restore, or a name no tenant can have */
  FEMU_AUTH_VIEW_TENANT_LIVE,
  FEMU_AUTH_VIEW_TENANT_DELETED /* deleted in this run */
} femu_auth_view_tenant_t;

femu_auth_view_tenant_t femu_auth_view_tenant(const femu_services_t *svc, femu_slice_t tenant, femu_arena_t *arena);

/* An account of the project (`tenant` empty) or of one of its tenants. */
typedef enum {
  FEMU_AUTH_VIEW_ACCOUNT_UNREADABLE = 0, /* out of memory, or a stored record that does not parse */
  FEMU_AUTH_VIEW_ACCOUNT_UNKNOWN,
  FEMU_AUTH_VIEW_ACCOUNT_DISABLED,
  FEMU_AUTH_VIEW_ACCOUNT_ACTIVE
} femu_auth_view_account_t;

femu_auth_view_account_t femu_auth_view_account(const femu_services_t *svc,
                                                femu_slice_t tenant,
                                                femu_slice_t uid,
                                                femu_arena_t *arena);

/* `femu_auth_token_tenant_admitted`: whether the claims' `firebase.tenant` may stand for Firestore (no claim, one that
 * is no string, or an empty one; or a tenant that exists or was deleted in this run, whose epoch the token names). */
bool femu_auth_view_tenant_claim_admitted(const femu_services_t *svc, const femu_json_val_t *claims, femu_arena_t *arena);

/* `auth_session_epoch_holds` for the project: whether the claims name the session epoch the project is in. */
bool femu_auth_view_project_epoch_holds(const femu_services_t *svc, const femu_json_val_t *claims);

/* Draws the session's signing key when it has none yet (`auth_session_key_ensure`). */
bool femu_auth_view_session_key_ensure(femu_services_t *svc);

/* Identity Toolkit's error envelope (`auth_reply_identity_error`). */
bool femu_auth_view_reply_identity_error(femu_arena_t *arena,
                                         uint16_t status,
                                         const char *reason,
                                         const char *message,
                                         uint16_t *out_status,
                                         const char **out_reason,
                                         const char **out_content_type,
                                         femu_slice_t *out_body);

#endif
