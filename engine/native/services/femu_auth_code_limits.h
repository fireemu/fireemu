#ifndef FEMU_AUTH_CODE_LIMITS_H
#define FEMU_AUTH_CODE_LIMITS_H
/* How long an outstanding code is kept, and how many of a kind there may be. */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"
#include "femu_svc_ascii.h"
#include "femu_svc_decimal.h"

/* What a stored code is when a new one of its kind is asked for: 0 stays, 1 is over, 2 is over but answered as expired
 * until the kind is full, 3 has no lifetime and may give its place up when the kind is full. A record without a time
 * stays. `lasting`: the code has no lifetime. `lapsed`: past its lifetime. `retained`: within the day an expired code
 * is still answered. `yields`: older than production was seen to answer such a code. */
static inline uint32_t femu_auth_code_standing(bool timed, bool lasting, bool lapsed, bool retained, bool yields)
  _ensures(return == (!timed ? 0 : lasting ? (yields ? 3 : 0) : !lapsed ? 0 : retained ? 2 : 1))
{
  if (!timed) return 0U;
  if (lasting) return yields ? 3U : 0U;
  if (!lapsed) return 0U;
  return retained ? 2U : 1U;
}

/* A project holds 1000 codes of one kind; an account holds 32 phone enrollment sessions that never expire. */
static inline bool femu_auth_codes_full(size_t total, size_t own)
  _ensures(return == (total >= 1000 || own >= 32))
{
  return total >= 1000U || own >= 32U;
}

/* Whether the code of (`created`, `seq`) is older than the oldest found so far. */
static inline bool femu_auth_code_older(bool found, int64_t created, uint64_t seq, int64_t oldest, uint64_t oldest_seq)
  _ensures(return == (!found || created < oldest || (created == oldest && seq < oldest_seq)))
{
  if (!found || created < oldest) return true;
  return created == oldest && seq < oldest_seq;
}

/* The number in a code's name, `<word>-<number>-<bits>`: the text between the first two hyphens, which starts at
 * `*from` and ends at `*to`. 0 without a number that fits. */
static inline uint64_t femu_auth_code_number(_array const uint8_t *name, size_t len, _out size_t *from, _out size_t *to)
  _requires(len <= name._length)
  _ensures(*from <= *to && *to <= len)
  _ensures(*from == 0 ==> (*to == 0 && return == 0 && _forall(size_t j, j < len ==> name[j] != 45)))
  _ensures(*from > 0 ==> (name[*from - 1] == 45 && _forall(size_t j, (_specint)j < (_specint)*from - 1 ==> name[j] != 45)))
  _ensures(_forall(size_t j, (*from <= j && j < *to) ==> name[j] != 45))
  _ensures((*from > 0 && *to < len) ==> name[*to] == 45)
  _ensures((*from < *to && _forall(size_t j, (*from <= j && j < *to) ==> FEMU_SVC_DIGIT(name[j])) &&
            FEMU_SVC_DECIMAL(name, *from, *to) <= 18446744073709551615) ==> (_specint)return == FEMU_SVC_DECIMAL(name, *from, *to))
  _ensures(!(*from < *to && _forall(size_t j, (*from <= j && j < *to) ==> FEMU_SVC_DIGIT(name[j])) &&
             FEMU_SVC_DECIMAL(name, *from, *to) <= 18446744073709551615) ==> return == 0)
{
  *from = 0U;
  *to = 0U;
  size_t first = femu_svc_find(name, 0U, len, 45U);
  if (first == len) return 0U;
  size_t second = femu_svc_find(name, first + 1U, len, 45U);
  *from = first + 1U;
  *to = second;
  uint64_t number = 0U;
  (void)femu_svc_decimal_bounded(name, first + 1U, second, 18446744073709551615ULL, &number);
  return number;
}

#endif
