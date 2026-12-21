#ifndef FEMU_STORAGE_FIREBASE_PLAN_H
#define FEMU_STORAGE_FIREBASE_PLAN_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* After a successful UUID allocation, keep a full list (0), set an empty list (1), prepend (2) or append (3). */
static inline uint32_t femu_storage_token_add(size_t length, uint64_t count, bool strict)
  _ensures(return == (length == 0 ? 1 : count >= 32 ? 0 : strict ? 2 : 3))
{
  if (length == 0U) return 1U;
  if (count >= 32ULL) return 0U;
  return strict ? 2U : 3U;
}

/* Explicit creation rejects a malformed command (1) before a full production list (2). Deletion (0) does neither. */
static inline uint32_t femu_storage_token_request(bool create, bool requested, bool strict, uint64_t count)
  _ensures(return == (!create ? 0 : !requested ? 1 : strict && count >= 32 ? 2 : 3))
{
  if (!create) return 0U;
  if (!requested) return 1U;
  if (strict && count >= 32ULL) return 2U;
  return 3U;
}

/* Deleting the last token publishes two changes, removal and replacement. Explicit commands use unsigned wraparound. */
static inline uint64_t femu_storage_token_change(uint64_t old, bool create, size_t kept, _out bool *mint)
  _ensures(*mint == (create || kept == 0))
  _ensures((create || kept != 0) ==> return == (old == 18446744073709551615ULL ? 0 : (_specint)old + 1))
  _ensures(!create && kept == 0 && old < 18446744073709551614ULL ==> (_specint)return == (_specint)old + 2)
  _ensures(!create && kept == 0 && old == 18446744073709551614ULL ==> return == 0)
  _ensures(!create && kept == 0 && old == 18446744073709551615ULL ==> return == 1)
{
  *mint = create || kept == 0U;
  uint64_t next = old == 18446744073709551615ULL ? 0ULL : old + 1ULL;
  if (create || kept != 0U) return next;
  return next == 18446744073709551615ULL ? 0ULL : next + 1ULL;
}

/* An unreadable name hides the object even if the path would also fail segment validation. */
static inline uint32_t femu_storage_fb_read_path(bool unreadable, bool empty_segment)
  _ensures(return == (unreadable ? 404 : empty_segment ? 400 : 0))
{
  if (unreadable) return 404U;
  return empty_segment ? 400U : 0U;
}

/* An authorized read returns missing (0), emulator or production bytes (1, 2), or metadata with or without minting (3, 4). */
static inline uint32_t femu_storage_fb_read_reply(bool found, bool media, bool strict, size_t token_length)
  _ensures(return == (!found ? 0 : media ? (strict ? 2 : 1) : token_length == 0 ? 3 : 4))
{
  if (!found) return 0U;
  if (media) return strict ? 2U : 1U;
  return token_length == 0U ? 3U : 4U;
}

/* A missing object cannot be deleted. Only production adds an explicit zero length to the 204. */
static inline uint32_t femu_storage_fb_delete_reply(bool found, bool strict)
  _ensures(return == (!found ? 0 : strict ? 2 : 1))
{
  if (!found) return 0U;
  return strict ? 2U : 1U;
}

/* Deny a missing update (0), keep an empty map (1), clone (2), or reject an allocation that lacks a spare entry (3). */
static inline uint32_t femu_storage_fb_patch_map(bool found, size_t count, size_t maximum)
  _ensures(return == (!found ? 0 : count == 0 ? 1 : count < maximum ? 2 : 3))
  _ensures(return == 2 ==> (_specint)count + 1 <= maximum)
{
  if (!found) return 0U;
  if (count == 0U) return 1U;
  return count < maximum ? 2U : 3U;
}

/* Apply the size limit to the bytes being finalized. A resumable request can finish with an empty last chunk. */
static inline uint32_t femu_storage_commit_place(bool session, uint64_t length, uint64_t received, uint64_t limit)
  _ensures(session ==> return == (received > limit ? 0 : 2))
  _ensures(!session ==> return == (length > limit ? 0 : 1))
{
  if (session) return received > limit ? 0U : 2U;
  return length > limit ? 0U : 1U;
}

/* Preserve a spill refusal (1) or report allocation failure (0). A successful Firebase upload with no token needs one (2). */
static inline uint32_t femu_storage_commit_finish(bool finished, bool firebase, size_t tokens, uint32_t status)
  _ensures(return == (!finished ? (status == 503 ? 1 : 0) : firebase && tokens == 0 ? 2 : 3))
{
  if (!finished) return status == 503U ? 1U : 0U;
  return firebase && tokens == 0U ? 2U : 3U;
}

/* A denied create closes the session. Other failures keep the upload retryable. */
static inline uint32_t femu_storage_commit_permission(bool allowed, uint32_t status)
  _ensures(return == (allowed ? 0 : status == 403 ? 1 : 2))
{
  if (allowed) return 0U;
  return status == 403U ? 1U : 2U;
}

/* Text slots reserve a trailing NUL. A nonempty JSON document is retained separately. */
static inline bool femu_storage_session_fields(size_t bucket, size_t name, size_t type, size_t length, bool allocated)
  _ensures(return == (bucket < 224 && name < 1025 && type < 256 && (length == 0 || allocated)))
{
  if (bucket >= 224U || name >= 1025U || type >= 256U) return false;
  return length == 0U || allocated;
}

/* Token commands and resumable continuations own their name checks. A one-shot upload must have a target. */
static inline uint32_t femu_storage_fb_post_route(bool token, bool resumable, bool command, bool named, bool multipart)
  _ensures(return == (token ? 1 : resumable || command ? 2 : !named ? 0 : multipart ? 3 : 4))
{
  if (token) return 1U;
  if (resumable || command) return 2U;
  if (!named) return 0U;
  return multipart ? 3U : 4U;
}

/* A missing part header (1) precedes parsing. Production distinguishes wrong counts (2) from invalid JSON (3).
 * Exact-count split failures and other emulator failures use the generic HTML response (4). */
static inline uint32_t femu_storage_fb_multipart(bool split, bool typed, bool document, bool strict, size_t count)
  _ensures(split ==> return == (!typed ? 1 : document ? 0 : strict ? 3 : 4))
  _ensures(!split ==> return == (strict && count != 2 ? 2 : 4))
{
  if (!split) return strict && count != 2U ? 2U : 4U;
  if (!typed) return 1U;
  if (document) return 0U;
  return strict ? 3U : 4U;
}

/* Keep the default (0), prefer an explicit JSON string including an empty one (1), or check a header for safe text (2).
 * A one-shot data part uses printf precision. A simple upload uses the fixed text slot. */
static inline uint32_t femu_storage_fb_type_source(bool multipart, bool named, bool strict, uint64_t length)
  _ensures(multipart ==> return == (named ? 1 : strict && length <= 2147483647ULL ? 2 : 0))
  _ensures(!multipart ==> return == (length > 0 && length <= 255 ? 2 : 0))
{
  if (!multipart) return length > 0ULL && length <= 255ULL ? 2U : 0U;
  if (named) return 1U;
  return strict && length <= 2147483647ULL ? 2U : 0U;
}

#endif
