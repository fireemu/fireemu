#ifndef FEMU_STORAGE_COMPAT_PLAN_H
#define FEMU_STORAGE_COMPAT_PLAN_H
#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
#include "pal.h"

/* On the shared HTTP listener, a disabled service (1) checks its body before reporting a missing route.
 * Otherwise handle the Firebase root (2 or 3), reject bad encoding (4) or continue to admission (0). */
static inline uint32_t femu_storage_compat_entry(bool disabled, bool root, bool get, bool bad)
  _ensures(return == (disabled ? 1 : root ? (get ? 2 : 3) : bad ? 4 : 0))
{
  if (disabled) return 1U;
  if (root) return get ? 2U : 3U;
  return bad ? 4U : 0U;
}

/* A list request (1) takes priority over Firebase (2) and JSON API (3) resumable uploads. */
static inline uint32_t femu_storage_compat_route(bool get, bool named, bool gcs, bool upload_path, bool firebase,
                                               bool resumable, size_t id)
  _ensures(return == (get && !named && id == 0 && !upload_path ? 1 : !gcs && (firebase || id > 0) ? 2 :
                      gcs && upload_path && (resumable || id > 0) ? 3 : 0))
{
  if (get && !named && id == 0U && !upload_path) return 1U;
  if (!gcs && (firebase || id > 0U)) return 2U;
  if (gcs && upload_path && (resumable || id > 0U)) return 3U;
  return 0U;
}

/* Duplicate tokens collapse before this decision. Only upload and finalize may occur together. */
static inline uint32_t femu_storage_compat_command(bool start, bool upload, bool finish, bool query, bool cancel)
  _ensures((return == 1) == (start && !upload && !finish && !query && !cancel))
  _ensures((return == 2) == (!start && (upload || finish) && !query && !cancel))
  _ensures((return == 3) == (!start && !upload && !finish && query && !cancel))
  _ensures((return == 4) == (!start && !upload && !finish && !query && cancel))
  _ensures(return <= 4)
{
  if (start) return upload || finish || query || cancel ? 0U : 1U;
  if (upload || finish) return query || cancel ? 0U : 2U;
  if (query) return cancel ? 0U : 3U;
  return cancel ? 4U : 0U;
}

/* A one-shot write is multipart (1) or raw (2). Other methods continue to the object path. */
static inline uint32_t femu_storage_compat_upload(bool post, bool put, bool multipart)
  _ensures(return == (post || put ? (multipart ? 1 : 2) : 0))
{
  if (!post && !put) return 0U;
  return multipart ? 1U : 2U;
}

/* A rules evaluation failure is distinct from a successful evaluation that denied the request. */
static inline uint32_t femu_storage_compat_approval(bool evaluated, bool allowed)
  _ensures(return == (!evaluated ? 500 : allowed ? 0 : 403))
{
  if (!evaluated) return 500U;
  return allowed ? 0U : 403U;
}

/* Keep a matching supplied principal (0), reject a mismatch (1), recover the saved principal (2) or restore
 * the starter's administrative flag (3). The caller compares equal-length values in constant time. */
static inline uint32_t femu_storage_compat_starter(size_t supplied, size_t saved, bool same)
  _ensures(return == (supplied > 0 ? (supplied == saved && same ? 0 : 1) : saved > 0 ? 2 : 3))
{
  if (supplied > 0U) return supplied == saved && same ? 0U : 1U;
  return saved > 0U ? 2U : 3U;
}

/* Query status uses the terminal label for both a successful commit and a denied commit. */
static inline uint32_t femu_storage_compat_query(uint32_t state)
  _ensures(return == (state == 1 ? 1 : state == 2 || state == 4 ? 2 : 3))
{
  if (state == 1U) return 1U;
  return state == 2U || state == 4U ? 2U : 3U;
}

/* Preserve the extracted chunk check's offset (1) and maximum (2) errors ahead of a prior declaration's
 * overrun (3) and a final length mismatch (4). */
static inline uint32_t femu_storage_compat_chunk(uint32_t step, bool supplied, bool known, bool final,
                                               uint64_t next, uint64_t saved)
  _ensures(return == (step == 1 ? 1 : step == 2 ? 2 : !supplied && known && next > saved ? 3 :
                      final && known && next != saved ? 4 : 0))
{
  if (step == 1U || step == 2U) return step;
  if (!supplied && known && next > saved) return 3U;
  return final && known && next != saved ? 4U : 0U;
}

/* A successful length fits the caller's size_t and agrees with every declared total. */
static inline bool femu_storage_compat_length(uint64_t received, uint64_t added, uint64_t limit, bool known,
                                             uint64_t saved, bool supplied, uint64_t total, _out uint64_t *result)
  _ensures(return == ((_specint)received + added <= limit && (!known || (_specint)received + added == saved) &&
                      (!supplied || (_specint)received + added == total)))
  _ensures(!return ==> *result == 0)
  _ensures(return ==> ((_specint)*result == (_specint)received + added && *result <= limit))
{
  *result = 0ULL;
  if (received > limit || added > limit - received) return false;
  uint64_t next = received + added;
  if ((known && next != saved) || (supplied && next != total)) return false;
  *result = next;
  return true;
}

/* Retryable failures retain the active session. Only Firebase records a denied finalization. */
static inline uint32_t femu_storage_compat_complete(bool gcs, bool ok, uint32_t status)
  _ensures(return == (status >= 500 || status == 429 || status == 402 ? 1 :
                      status == 200 && (!gcs || ok) ? 2 : !gcs && status == 403 ? 4 : 3))
  _ensures(return >= 1 && return <= 4)
{
  if (status >= 500U || status == 429U || status == 402U) return 1U;
  if (status == 200U && (!gcs || ok)) return 2U;
  return !gcs && status == 403U ? 4U : 3U;
}

/* JSON API continuation accepts PUT (0). DELETE refuses a finalized upload (1) and otherwise cancels (2). */
static inline uint32_t femu_storage_compat_method(bool remove, bool put, uint32_t state)
  _ensures(return == (remove ? (state == 2 ? 1 : 2) : put ? 0 : 3))
{
  if (remove) return state == 2U ? 1U : 2U;
  return put ? 0U : 3U;
}

/* Header syntax (1) and a nonempty probe (2) take precedence over cancellation (3). A probe can replay (4)
 * or report progress (5). Only an active session accepts new bytes (0 rather than 6). */
static inline uint32_t femu_storage_compat_response(bool header, uint32_t form, size_t body, uint32_t state)
  _ensures(return == (header && form == 0 ? 1 : header && form == 1 && body != 0 ? 2 : state == 3 ? 3 :
                      header && form == 1 ? (state == 2 ? 4 : 5) : state == 1 ? 0 : 6))
{
  if (header && form == 0U) return 1U;
  if (header && form == 1U && body != 0U) return 2U;
  if (state == 3U) return 3U;
  if (header && form == 1U) return state == 2U ? 4U : 5U;
  return state == 1U ? 0U : 6U;
}

/* A whole upload cannot follow a partial chunk. The zero form also requires an empty body. */
static inline uint32_t femu_storage_compat_whole(bool zero, uint64_t received, uint64_t body, uint64_t limit,
                                               bool known, uint64_t saved)
  _ensures(return == (received != 0 || (zero && body != 0) ? 1 : body > limit ? 2 : known && body != saved ? 3 : 0))
{
  if (received != 0ULL || (zero && body != 0ULL)) return 1U;
  if (body > limit) return 2U;
  return known && body != saved ? 3U : 0U;
}

/* A successful JSON API finalization retains an earlier total unless the last request provides its own. */
static inline bool femu_storage_compat_remember(bool zero, bool supplied, uint64_t total, bool known,
                                               uint64_t saved, _out uint64_t *value)
  _ensures(return == (zero || supplied || known))
  _ensures(*value == (zero ? 0 : supplied ? total : saved))
{
  *value = zero ? 0ULL : supplied ? total : saved;
  return zero || supplied || known;
}

/* A Range reply has an inclusive last byte. No bytes received means no Range header. */
static inline bool femu_storage_compat_progress(size_t received, _out size_t *last)
  _ensures(return == (received > 0))
  _ensures(!return ==> *last == 0)
  _ensures(return ==> (_specint)*last + 1 == received)
{
  *last = received == 0U ? 0U : received - 1U;
  return received > 0U;
}

/* PATCH validates the object document before revealing whether a target exists. */
static inline uint32_t femu_storage_compat_patch(bool parsed, bool object, bool found, bool gcs)
  _ensures(return == (!parsed || !object ? 400 : found ? 0 : gcs ? 404 : 403))
{
  if (!parsed || !object) return 400U;
  if (found) return 0U;
  return gcs ? 404U : 403U;
}

/* An old and incoming map need at most their combined member count. Zero members need no allocation. */
static inline bool femu_storage_compat_slots(size_t stored, size_t incoming, size_t maximum, _out size_t *slots)
  _ensures(return == ((_specint)stored + incoming <= maximum))
  _ensures(return ==> ((_specint)*slots == (_specint)stored + incoming && *slots <= maximum))
  _ensures(!return ==> *slots == 0)
{
  *slots = 0U;
  if (stored > maximum || incoming > maximum - stored) return false;
  *slots = stored + incoming;
  return true;
}

/* A query token (1) overrides metadata. Only Firebase mints a missing token (2). */
static inline uint32_t femu_storage_compat_token(bool gcs, size_t supplied, size_t stored)
  _ensures(return == (supplied != 0 ? 1 : !gcs && stored == 0 ? 2 : 0))
{
  if (supplied != 0U) return 1U;
  return !gcs && stored == 0U ? 2U : 0U;
}

/* A formatting error or truncation cannot provide a complete field. Capacity includes the NUL. */
static inline uint32_t femu_storage_format_length(int written, uint32_t capacity)
  _ensures((_specint)return == (written > 0 && (_specint)written < capacity ? (_specint)written : 0))
  _ensures(return > 0 ==> return < capacity)
{
  if (written <= 0) return 0U;
  uint32_t length = (uint32_t)written;
  return length < capacity ? length : 0U;
}

/* A matching token suppresses rules only for an existing object. Both media selectors use the same body. */
static inline bool femu_storage_compat_media(bool alt, bool download, bool enforce, bool found, bool matched,
                                           _out bool *rules)
  _ensures(return == (alt || download))
  _ensures(*rules == (enforce && !(found && matched)))
{
  *rules = enforce && !(found && matched);
  return alt || download;
}
#endif
