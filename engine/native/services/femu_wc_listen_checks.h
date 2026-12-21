#ifndef FEMU_WC_LISTEN_CHECKS_H
#define FEMU_WC_LISTEN_CHECKS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* The strict body bound applies both to production-shaped requests and to a server enforcing production limits. */
static inline uint32_t femu_wc_bytes_limit(bool strict, bool enforce)
  _ensures(return == (strict || enforce ? 16777215 : 16777216))
{
  return strict || enforce ? 16777215U : 16777216U;
}

/* The next gRPC frame must consume a nonempty prefix of the remaining input. Zero signals a parse error. */
static inline size_t femu_wc_frame_next(size_t len, size_t pos, bool parsed, size_t consumed)
  _ensures((_specint)return == (parsed && consumed > 0 && (_specint)pos + consumed <= (_specint)len ? (_specint)pos + consumed : 0))
  _ensures(return == 0 || (pos < return && return <= len))
{
  if (!parsed || consumed == 0U || pos > len || consumed > len - pos) return 0U;
  return pos + consumed;
}

/* The number of headers is retained separately, even if the sole token cannot be copied. */
static inline bool femu_wc_copy_initial_token(size_t count, size_t len, size_t limit)
  _ensures(return == (count == 1 && len > 0 && len <= limit))
{
  return count == 1U && len > 0U && len <= limit;
}

#define FEMU_WC_BIND_NONE 0U
#define FEMU_WC_BIND_COPY 1U
#define FEMU_WC_BIND_REJECT 2U
static inline uint32_t femu_wc_bind_app(bool enforced, bool identity, size_t len, size_t capacity)
  _ensures(return == (!enforced || !identity ? 0 : len > capacity ? 2 : 1))
{
  if (!enforced || !identity) return FEMU_WC_BIND_NONE;
  return len > capacity ? FEMU_WC_BIND_REJECT : FEMU_WC_BIND_COPY;
}

/* Only bound streams need a replacement credential check. */
#define FEMU_WC_ACCESS_SKIP 0U
#define FEMU_WC_ACCESS_OPEN 1U
#define FEMU_WC_ACCESS_RECHECK 2U
static inline uint32_t femu_wc_access_stage(bool opening, bool present, bool bound)
  _ensures(return == (opening ? 1 : present && bound ? 2 : 0))
{
  if (opening) return FEMU_WC_ACCESS_OPEN;
  return present && bound ? FEMU_WC_ACCESS_RECHECK : FEMU_WC_ACCESS_SKIP;
}

static inline bool femu_wc_replacement_valid(bool identity, bool same_app, bool have_epoch, bool same_epoch)
  _ensures(return == (identity && same_app && have_epoch && same_epoch))
{
  return identity && same_app && have_epoch && same_epoch;
}

/* Error messages for a failed JSON to Listen request conversion, selected by gRPC status. */
#define FEMU_WC_LISTEN_INVALID 1U
#define FEMU_WC_LISTEN_UNSUPPORTED 2U
#define FEMU_WC_LISTEN_OOM 3U
static inline uint32_t femu_wc_listen_error(uint32_t code)
  _ensures(return == (code == 3 ? 1 : code == 12 ? 2 : 3))
{
  if (code == 3U) return FEMU_WC_LISTEN_INVALID;
  return code == 12U ? FEMU_WC_LISTEN_UNSUPPORTED : FEMU_WC_LISTEN_OOM;
}

/* A target limit or a bad ID is reported after the arrays that were already accepted. */
static inline bool femu_wc_preserve_queue(uint32_t code, bool refused_id)
  _ensures(return == (code == 8 || refused_id))
{
  return code == 8U || refused_id;
}

#define FEMU_WC_USE_LISTEN 0U
#define FEMU_WC_REUSE_WRITE 1U
#define FEMU_WC_OPEN_WRITE 2U
static inline uint32_t femu_wc_schedule_write(bool write, bool started)
  _ensures(return == (write ? (started ? 1 : 2) : 0))
{
  if (!write) return FEMU_WC_USE_LISTEN;
  return started ? FEMU_WC_REUSE_WRITE : FEMU_WC_OPEN_WRITE;
}

#endif
