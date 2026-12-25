#ifndef FEMU_PIPELINE_UNARY_DECISIONS_H
#define FEMU_PIPELINE_UNARY_DECISIONS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* The final two path segments identify the collection and document. Parent ends before the collection slash. */
static inline bool femu_unary_reference(size_t doc, size_t coll, size_t len, bool parent, bool document, _out size_t *start, _out size_t *count)
  _requires(coll <= doc && doc <= len)
  _ensures(return == (coll > 0 && doc < len && coll < doc - 1))
  _ensures(!return ==> *start == 0 && *count == 0)
  _ensures(return ==> *start == (parent ? 0 : document ? doc : coll))
  _ensures(return ==> *count == (parent ? coll - 1 : document ? len - doc : doc - 1 - coll))
  _ensures(*start <= len && *count <= len - *start)
{
  *start = 0U;
  *count = 0U;
  if (!coll || doc == len || coll >= doc - 1U) return false;
  if (parent) *count = coll - 1U;
  else if (document) {
    *start = doc;
    *count = len - doc;
  } else {
    *start = coll;
    *count = doc - 1U - coll;
  }
  return true;
}

/* A negative remainder shifts the truncated quotient down one second. Check both timestamp limits before subtracting. */
static inline bool femu_unary_seconds(int64_t quotient, bool borrow, _out int64_t *seconds)
  _ensures(return == ((_specint)quotient - (borrow ? 1 : 0) >= -62135596800 && (_specint)quotient - (borrow ? 1 : 0) <= 253402300799))
  _ensures(return ==> *seconds == (borrow ? quotient - 1 : quotient))
  _ensures(!return ==> *seconds == 0)
{
  *seconds = 0;
  if (borrow) {
    if (quotient <= -62135596800LL || quotient > 253402300800LL) return false;
    *seconds = quotient - 1;
  } else {
    if (quotient < -62135596800LL || quotient > 253402300799LL) return false;
    *seconds = quotient;
  }
  return true;
}

/* Strict byte conversion refuses ASCII letters. Other bytes, including values above 127, are unchanged. */
static inline bool femu_unary_ascii(uint8_t byte, bool upper, bool strict, _out uint8_t *result)
  _ensures(return == !(strict && ((byte >= 65 && byte <= 90) || (byte >= 97 && byte <= 122))))
  _ensures(*result == (strict ? byte : upper && byte >= 97 && byte <= 122 ? byte - 32 : !upper && byte >= 65 && byte <= 90 ? byte + 32 : byte))
{
  bool lower = byte >= 97U && byte <= 122U;
  bool capital = byte >= 65U && byte <= 90U;
  *result = byte;
  if (strict) return !lower && !capital;
  if (upper && lower) *result = (uint8_t)(byte - 32U);
  else if (!upper && capital) *result = (uint8_t)(byte + 32U);
  return true;
}

#endif
