#ifndef FEMU_AUTHCFG_BEARER_RESULT_H
#define FEMU_AUTHCFG_BEARER_RESULT_H

#include "femu_bearer.h"
#include "pal.h"

static inline femu_bearer_verdict_t bearer_refuse(_out femu_bearer_verdict_t *out, femu_bearer_verdict_t verdict)
  _ensures(*out == verdict && return == verdict)
{
  *out = verdict;
  return verdict;
}

/* The payload: a JSON object, or the token is malformed. */
static inline femu_bearer_verdict_t bearer_take_payload(bool object, _out bool *decoded, _out femu_bearer_verdict_t *verdict)
  _ensures(*decoded == object && *verdict == return && return == (object ? 0 : 1))
{
  *decoded = object;
  *verdict = object ? FEMU_BEARER_OK : FEMU_BEARER_MALFORMED;
  return *verdict;
}

#endif
