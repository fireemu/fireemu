#ifndef FEMU_AUTH_OIDC_RESUME_H
#define FEMU_AUTH_OIDC_RESUME_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

#define FEMU_OIDC_NO_RESUME 0U
#define FEMU_OIDC_REJECT_RESUME 1U
#define FEMU_OIDC_READ_RESUME 2U
/* A null continuation is an ordinary request. A supplied one must be the only source of credentials. */
static inline uint32_t femu_oidc_resume_shape(bool absent, bool text, size_t len, bool post_absent, bool pending_id_absent)
  _ensures(return == (absent ? 0 : (text && len >= 1 && len <= 256 && post_absent && pending_id_absent ? 2 : 1)))
{
  if (absent) return FEMU_OIDC_NO_RESUME;
  if (!text || len == 0U || len > 256U || !post_absent || !pending_id_absent) return FEMU_OIDC_REJECT_RESUME;
  return FEMU_OIDC_READ_RESUME;
}

#define FEMU_OIDC_RESUME_ORIGINAL 1U
#define FEMU_OIDC_RESUME_MISMATCH 2U
/* Missing information in the saved request is a token error. A different incoming URI is a request error. */
static inline uint32_t femu_oidc_resume_uri(bool saved, bool supplied, bool equal)
  _ensures(return == (!saved ? 1 : (!supplied || !equal ? 2 : 0)))
{
  if (!saved) return FEMU_OIDC_RESUME_ORIGINAL;
  if (!supplied || !equal) return FEMU_OIDC_RESUME_MISMATCH;
  return 0U;
}

/* Reserve one position for the saved postBody in addition to the incoming members. Zero marks an unrepresentable array. */
static inline size_t femu_oidc_resume_slots(size_t count, size_t limit)
  _ensures(return == (count >= limit ? 0 : count + 1))
  _ensures(return <= limit)
{
  if (count >= limit) return 0U;
  return count + 1U;
}

#define FEMU_OIDC_MEMBER_SKIP 0U
#define FEMU_OIDC_MEMBER_COPY 1U
#define FEMU_OIDC_MEMBER_INSERT 2U
/* Drop both credential fields, and insert postBody before the first lexically greater key. */
static inline uint32_t femu_oidc_resume_member(bool pending, bool post, bool placed, bool after_post)
  _ensures(return == (pending || post ? 0 : (!placed && after_post ? 2 : 1)))
{
  if (pending || post) return FEMU_OIDC_MEMBER_SKIP;
  if (!placed && after_post) return FEMU_OIDC_MEMBER_INSERT;
  return FEMU_OIDC_MEMBER_COPY;
}

/* Named sessions have their own registry generation. Explicit invalidation affects both kinds of scope. */
static inline bool femu_oidc_scope_active(bool invalid, bool daemon, uint64_t saved, uint64_t current)
  _ensures(return == (!invalid && (!daemon || current == saved)))
{
  if (invalid) return false;
  if (daemon && saved != current) return false;
  return true;
}

/* Recheck both the tenant ID and the incarnation after the blocking service callback. */
static inline bool femu_oidc_scope_matches(bool generation, bool same_tenant, uint64_t saved, uint64_t current)
  _ensures(return == (generation && same_tenant && saved == current))
{
  if (!generation || !same_tenant) return false;
  return saved == current;
}

/* An enabled provider must still have the exact issuer and client that were checked. */
static inline bool femu_oidc_provider_unchanged(bool found, bool enabled, bool issuer, bool client)
  _ensures(return == (found && enabled && issuer && client))
{
  return found && enabled && issuer && client;
}

#define FEMU_OIDC_RESPONSE_LEAVE 0U
#define FEMU_OIDC_RESPONSE_REUSE 1U
#define FEMU_OIDC_RESPONSE_MINT 2U
/* Only the recorded success, challenge and linking responses can carry a continuation. An incoming handle takes priority over minting one. */
static inline uint32_t femu_oidc_response_action(bool provider, bool id_token, bool mfa, bool confirm, bool email_exists,
                                                  bool federated_link, bool provider_link, size_t incoming)
  _ensures(return == (!provider || !(id_token || mfa || confirm || email_exists || federated_link || provider_link) ? 0 :
                      (incoming > 0 ? 1 : 2)))
{
  if (!provider) return FEMU_OIDC_RESPONSE_LEAVE;
  if (!id_token && !mfa && !confirm && !email_exists && !federated_link && !provider_link) return FEMU_OIDC_RESPONSE_LEAVE;
  return incoming > 0U ? FEMU_OIDC_RESPONSE_REUSE : FEMU_OIDC_RESPONSE_MINT;
}

#endif
