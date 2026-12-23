#ifndef FEMU_STORAGE_LIFECYCLE_H
#define FEMU_STORAGE_LIFECYCLE_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* Storage upload states are fixed by static assertions in femu_storage.c. A free slot always wins.
 * Until one is found, remember the first inactive slot, or count when there is none. */
static inline size_t femu_storage_slot_step(size_t at, size_t saved, size_t count, uint32_t state)
  _requires(at < count && (saved == count || saved < at))
  _ensures(return <= at || return == count)
  _ensures(return == (state == 0 || (saved == count && state != 1) ? at : saved))
{
  if (state == 0U) return at;
  return state != 1U && saved == count ? at : saved;
}

/* The retained byte count after releasing a buffer and its metadata, clamped at zero. */
static inline size_t femu_storage_remaining_memory(size_t held, size_t capacity, size_t metadata)
  _ensures((_specint)capacity + metadata >= held ==> return == 0)
  _ensures((_specint)capacity + metadata < held ==> (_specint)return + capacity + metadata == held)
{
  if (capacity >= held) return 0U;
  size_t rest = held - capacity;
  return metadata < rest ? rest - metadata : 0U;
}

/* Finalize without growing the retained buffer. Borrow the chunk (0) or the buffer (1), join both in the arena
 * (2), or refuse (3). A joined payload must fit both the remaining budget and a size_t. */
static inline uint32_t femu_storage_final_media(size_t received, size_t chunk, size_t held, size_t budget, _out size_t *total)
  _requires(received <= held && held <= budget)
  _ensures(return == (received == 0 ? 0 : chunk == 0 ? 1 : (_specint)chunk + held > budget ? 3 : 2))
  _ensures(return == 3 ==> *total == 0)
  _ensures(return != 3 ==> (_specint)*total == (_specint)received + chunk)
  _ensures(return == 2 ==> *total <= budget)
{
  *total = chunk;
  if (received == 0U) return 0U;
  *total = received;
  if (chunk == 0U) return 1U;
  if (chunk > budget - held) {
    *total = 0U;
    return 3U;
  }
  *total = received + chunk;
  return 2U;
}

/* A metadata document must fit its own limit before checking the shared upload budget. */
static inline uint32_t femu_storage_start_budget(size_t len, size_t held, size_t limit, size_t budget)
  _ensures(return == (len > limit ? 1 : (_specint)len + held > budget ? 2 : 0))
{
  if (len > limit) return 1U;
  if (held > budget) return 2U;
  return len > budget - held ? 2U : 0U;
}

/* The starter credential includes a trailing zero even for an empty, present header. */
static inline size_t femu_storage_starter_bytes(bool ready, bool present, size_t len)
  _ensures(return == ((ready && present && len <= 8300) ? len + 1 : 0))
{
  if (!ready || !present || len > 8300U) return 0U;
  return len + 1U;
}

/* The trailing pathname includes the terminator in suffix. Zero denotes an allocation that would overflow. */
static inline size_t femu_storage_blob_capacity(size_t root, size_t header, size_t suffix, size_t limit)
  _ensures((_specint)root + header + suffix > limit ==> return == 0)
  _ensures((_specint)root + header + suffix <= limit ==> (_specint)return == (_specint)root + header + suffix)
  _ensures(return <= limit)
{
  if (header > limit || suffix > limit - header) return 0U;
  size_t extra = header + suffix;
  if (root > limit - extra) return 0U;
  return root + extra;
}

/* Finalization reads memory (0), reads a file back into memory after a rollback (1), or commits the file (2). */
static inline uint32_t femu_storage_finish_place(bool file, uint64_t received, uint64_t threshold)
  _ensures(return == (!file ? 0 : received < threshold ? 1 : 2))
{
  if (!file) return 0U;
  return received < threshold ? 1U : 2U;
}

/* An attached file (2) has priority over encoded data (1) and the empty object (0). */
static inline uint32_t femu_storage_read_place(bool file, size_t encoded)
  _ensures(return == (file ? 2 : encoded > 0 ? 1 : 0))
{
  if (file) return 2U;
  return encoded > 0U ? 1U : 0U;
}

/* Advance by complete 64-byte blocks only. The residual bytes begin at the returned offset. */
static inline size_t femu_storage_digest_progress(size_t from, size_t length, _out size_t *blocks, _out size_t *tail)
  _requires(from <= length)
  _ensures(from <= return && return <= length)
  _ensures((_specint)return == (_specint)from + 64 * (_specint)*blocks)
  _ensures(*tail < 64 && (_specint)return + *tail == length)
{
  size_t n = (length - from) / 64U;
  *blocks = n;
  size_t end = from + n * 64U;
  *tail = length - end;
  return end;
}

/* Only an object-size failure ends the session. Allocation, spill I/O and budget failures remain retryable. */
static inline uint32_t femu_storage_append_status(uint32_t result)
  _ensures(return == (result == 3 ? 500 : result == 4 ? 503 : result == 2 ? 429 : 413))
{
  if (result == 3U) return 500U;
  if (result == 4U) return 503U;
  return result == 2U ? 429U : 413U;
}

/* Firebase reports active (0), cancelled (1) or final (2). A denied session counts as final. */
static inline uint32_t femu_storage_query_headers(uint32_t state, bool strict, _out bool *granularity, _out bool *size)
  _ensures(return == (state == 1 ? 0 : state == 3 ? 1 : 2))
  _ensures(*granularity == (strict && state == 1))
  _ensures(*size == (!strict || state != 3))
{
  *granularity = strict && state == 1U;
  *size = !strict || state != 3U;
  if (state == 1U) return 0U;
  return state == 3U ? 1U : 2U;
}

/* A cancel is refused after finalization (0), closes an active session (1) or repeats the answer (2). */
static inline uint32_t femu_storage_cancel_step(uint32_t state)
  _ensures(return == ((state == 2 || state == 4) ? 0 : state == 1 ? 1 : 2))
{
  if (state == 2U || state == 4U) return 0U;
  return state == 1U ? 1U : 2U;
}

/* Firebase parses an upload offset before examining the state. A finalize without an upload replays the last
 * outcome. Zero continues processing. */
static inline uint32_t femu_storage_fb_resume(uint32_t state, bool upload, bool finalize)
  _ensures(return == (upload ? 0 : !finalize ? 400 : state == 4 ? 403 : state == 2 ? 200 : state == 1 ? 0 : 400))
{
  if (upload) return 0U;
  if (!finalize) return 400U;
  if (state == 4U) return 403U;
  if (state == 2U) return 200U;
  return state == 1U ? 0U : 400U;
}

/* An ended session (1) wins over a wrong offset (2), otherwise a chunk may be appended (0). */
static inline uint32_t femu_storage_fb_chunk(uint32_t state, uint64_t offset, uint64_t received)
  _ensures(return == (state != 1 ? 1 : offset != received ? 2 : 0))
{
  if (state != 1U) return 1U;
  return offset != received ? 2U : 0U;
}

/* A JSON API probe may read a finalized object. A cancellation or invalid phase precedes a bucket mismatch. */
static inline uint32_t femu_storage_json_phase(uint32_t state, bool probe, bool own_bucket)
  _ensures(return == (state == 3 ? 499 : (state == 4 || (state == 2 && !probe)) ? 400 :
                      !own_bucket ? 404 : state == 2 ? 200 : probe ? 308 : 0))
{
  if (state == 3U) return 499U;
  if (state == 4U || (state == 2U && !probe)) return 400U;
  if (!own_bucket) return 404U;
  if (state == 2U) return 200U;
  return probe ? 308U : 0U;
}

/* An empty-body `bytes STAR/N` frame with an explicit total equal to the received byte count finalizes an active
 * resumable upload whose total was not yet declared (Go's resumable client sends `bytes S-E/STAR` chunks followed by
 * `bytes STAR/N` when the payload is an exact multiple of the chunk size). When the total was already declared on an
 * earlier chunk, `bytes STAR/N` remains a status probe. */
static inline bool femu_storage_probe_finalizes(uint32_t state, bool has_range, bool probe, bool star_zero, bool has_total, uint64_t total, bool has_declared_total, uint64_t received, size_t body_len)
  _ensures(return == (state == 1 && has_range && body_len == 0 && !has_declared_total &&
                      ((star_zero && received == 0) || (probe && has_total && total == received))))
{
  if (state != 1U || !has_range || body_len != 0U || has_declared_total) return false;
  if (star_zero) return received == 0ULL;
  return probe && has_total && total == received;
}

/* `X-GUploader-No-308: yes` (ASCII case-insensitive after trimming spaces/tabs) asks the server to return 200 OK
 * with `X-Http-Status-Code-Override: 308` instead of a bare 308 Resume Incomplete. */
static inline bool femu_storage_no_308_value(_array const uint8_t *val, size_t len)
  _requires(len <= val._length)
  _ensures(return == (len == 3 &&
                      (val[0] == 121 || val[0] == 89) &&
                      (val[1] == 101 || val[1] == 69) &&
                      (val[2] == 115 || val[2] == 83)))
{
  if (len != 3U) return false;
  return (val[0] == 121U || val[0] == 89U) &&
         (val[1] == 101U || val[1] == 69U) &&
         (val[2] == 115U || val[2] == 83U);
}

/* A closed Content-Range must parse, have a nonnegative span and admit an exclusive end. */
static inline bool femu_storage_bad_range(bool finite, uint32_t form, uint64_t start, uint64_t end)
  _ensures(return == (finite && (form == 0 || end < start || end == 18446744073709551615ULL)))
{
  return finite && (form == 0U || end < start || end == 18446744073709551615ULL);
}

/* Check the body length before the declared size. Open-ended and absent ranges do not imply a body length. */
static inline uint32_t femu_storage_chunk_span(bool finite, uint64_t start, uint64_t end, uint64_t body,
                                               bool has_total, uint64_t total, _out uint64_t *width)
  _requires(finite ==> (start <= end && end < 18446744073709551615ULL))
  _ensures(!finite ==> (return == 0 && *width == 0))
  _ensures(finite ==> ((_specint)start + *width == (_specint)end + 1 && *width > 0))
  _ensures(finite ==> return == (*width != body ? 1 : has_total && end >= total ? 2 : 0))
{
  *width = 0U;
  if (!finite) return 0U;
  *width = end - start + 1U;
  if (*width != body) return 1U;
  return has_total && end >= total ? 2U : 0U;
}

/* A size above the object limit takes priority over a changed declaration. */
static inline uint32_t femu_storage_declared_size(uint64_t total, uint64_t limit, bool already, uint64_t previous)
  _ensures(return == (total > limit ? 413 : already && total != previous ? 400 : 0))
{
  if (total > limit) return 413U;
  return already && total != previous ? 400U : 0U;
}

static inline bool femu_storage_end_upload(bool has_range, bool open, bool has_total, uint64_t end, uint64_t total)
  _ensures(return == (!has_range || open || (has_total && (_specint)end + 1 == total)))
{
  if (!has_range || open) return true;
  return has_total && end != 18446744073709551615ULL && end + 1U == total;
}

/* The JSON API distinguishes a missing id from a supplied empty id for DELETE only.
 * Return 1 for a cancel, 2 for a PUT on a session, 400 for a missing required id, or 0 for a new upload. */
static inline uint32_t femu_storage_upload_route(bool supplied, size_t len, bool cancel, bool put)
  _ensures(return == (cancel ? (supplied ? 1 : 400) : (supplied && len > 0) ? 2 : put ? 400 : 0))
{
  if (cancel) return supplied ? 1U : 400U;
  if (supplied && len > 0U) return 2U;
  return put ? 400U : 0U;
}

/* The legacy Firebase endpoint replays a denial only on a bodyless finalize. */
static inline bool femu_storage_denied_replay(uint32_t state, bool uploading, bool finalizing, size_t body)
  _ensures(return == (state == 4 && !uploading && finalizing && body == 0))
{
  return state == 4U && !uploading && finalizing && body == 0U;
}

/* A strict cancellation replies to the origin saved at session start. */
static inline bool femu_storage_cancel_origin(bool strict, size_t len)
  _ensures(return == (strict && len > 0))
{
  return strict && len > 0U;
}
#endif
