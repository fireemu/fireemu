#ifndef FEMU_DIAG_LOG_H
#define FEMU_DIAG_LOG_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* The recent Security Rules denials of a daemon, kept for its diagnostic bundle (femu_diag_bundle.c).
 *
 * Recording is always on: a bundle is asked for after the failure, when it is too late to switch anything on. The texts are
 * kept as they are, which costs a refused request a few copies, and the bundle redacts them when it is asked for; only a
 * text that has to be cut is redacted before, because a cut secret may no longer look like one. */

#define FEMU_DIAG_DENIALS 64U
#define FEMU_DIAG_NO_RULES "no Security Rules are loaded"

/* The slot of the denial that was recorded `back` records before the newest of `total`. */
static inline size_t femu_diag_slot(uint64_t total, size_t back)
  _requires(back < 64 && back < total)
  _ensures(return < 64 && (_specint)return == ((_specint)total - 1 - (_specint)back) % 64)
{
  return (size_t)((total - 1U - (uint64_t)back) % 64U);
}

/* How many of `total` denials are still in the ring. */
static inline size_t femu_diag_kept(uint64_t total)
  _ensures(return == (total < 64 ? total : 64))
{
  return total < 64U ? (size_t)total : 64U;
}

/* A denial is counted on the newest record when it repeats it, so that a client that retries in a loop does not push
 * the other denials out. */
static inline bool femu_diag_repeats(uint64_t total, bool same, uint32_t count)
  _ensures(return == (total != 0 && same && count < 4294967295))
{
  return total != 0U && same && count < 4294967295U;
}

#ifndef C2PULSE
#include "femu_slice.h"

typedef struct {
  uint32_t count;      /* How many times in a row; at least 1. */
  bool signed_in;      /* The request carried a user. */
  int64_t seconds;     /* Wall clock of the last one. */
  uint32_t nanos;
  char service[16], method[16];
  char path[512], location[160], uid[160], reason[160];
} femu_diag_denial_t;

typedef struct {
  uint64_t total;                /* Records ever started; the ring keeps the newest FEMU_DIAG_DENIALS. */
  femu_diag_denial_t *entries;   /* NULL until the first denial. */
} femu_diag_log_t;

/* The bytes of `text` a bundle may show (femu_diag_cut with the table of names). `key`: the text names a value. */
size_t femu_diag_shown(femu_slice_t text, bool key);

/* Records one denial. Without memory the denial is not recorded; the request is answered all the same. */
void femu_diag_log_denial(femu_diag_log_t *log, const char *service, const char *method, femu_slice_t path,
                          femu_slice_t location, bool signed_in, femu_slice_t uid, const char *reason);

/* The denial recorded `back` records before the newest; NULL when there is none. */
const femu_diag_denial_t *femu_diag_log_at(const femu_diag_log_t *log, size_t back);

void femu_diag_log_destroy(femu_diag_log_t *log);
#endif
#endif
