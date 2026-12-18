#ifndef FEMU_PIPELINE_VALUE_WIRE_H
#define FEMU_PIPELINE_VALUE_WIRE_H
#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
#include "pal.h"

/* 0 denotes a shared digit, 1 a standard digit, 2 a URL-safe digit and 3 a refusal. */
static inline uint32_t femu_pipeline_digit(uint8_t c)
  _ensures((return == 0) == ((c >= 65 && c <= 90) || (c >= 97 && c <= 122) || (c >= 48 && c <= 57)))
  _ensures((return == 1) == (c == 43 || c == 47))
  _ensures((return == 2) == (c == 45 || c == 95))
  _ensures(return <= 3)
{
  if ((c >= 65U && c <= 90U) || (c >= 97U && c <= 122U) || (c >= 48U && c <= 57U)) return 0U;
  if (c == 43U || c == 47U) return 1U;
  if (c == 45U || c == 95U) return 2U;
  return 3U;
}

#define FEMU_PIPELINE_STD(c) (c == 43 || c == 47)
#define FEMU_PIPELINE_URL(c) (c == 45 || c == 95)
#define FEMU_PIPELINE_DIGIT(c) ((c >= 65 && c <= 90) || (c >= 97 && c <= 122) || (c >= 48 && c <= 57) || \
                                FEMU_PIPELINE_STD(c) || FEMU_PIPELINE_URL(c))
#define FEMU_PIPELINE_DIGITS_OK(b, n)                                                                           \
  ((_specint)n % 4 != 1 && _forall(size_t k, k < n ==> FEMU_PIPELINE_DIGIT(b[k])) &&                           \
   _forall(size_t p, (p < n && FEMU_PIPELINE_STD(b[p])) ==> _forall(size_t q, q < n ==> !FEMU_PIPELINE_URL(b[q]))))

/* Where the trailing `=` of the first `len` bytes begin. */
static inline size_t femu_pipeline_unpadded(_array const uint8_t *bytes, size_t len)
  _requires(len <= bytes._length)
  _ensures(return <= len)
  _ensures(return > 0 ==> bytes[return - 1] != 61)
  _ensures(_forall(size_t k, (return <= k && k < len) ==> bytes[k] == 61))
{
  size_t n = len;
  while (n > 0U)
    _invariant(n <= len && len <= bytes._length)
    _invariant(_forall(size_t k, (n <= k && k < len) ==> bytes[k] == 61))
    _decreases(n)
  {
    if (bytes[n - 1U] != 61U) return n;
    n--;
  }
  return 0U;
}

/* ExecutePipeline bytesValue strips all trailing padding (femu_pipeline_unpadded) and forbids mixed alphabets: the
 * `n` digits without padding: no length of 4k + 1, every byte a digit, and not both alphabets' own digits. */
/* The first byte before `n` that `kind` names (1 standard, 2 URL-safe, 3 none of the digits), or `n`. */
static inline size_t femu_pipeline_first_kind(_array const uint8_t *bytes, size_t n, uint32_t kind)
  _requires(n <= bytes._length && kind >= 1 && kind <= 3)
  _ensures(return <= n)
  _ensures(return < n ==> (kind == 1 ? FEMU_PIPELINE_STD(bytes[return]) : kind == 2 ? FEMU_PIPELINE_URL(bytes[return]) :
                           !FEMU_PIPELINE_DIGIT(bytes[return])))
  _ensures(_forall(size_t k, k < return ==> (kind == 1 ? !FEMU_PIPELINE_STD(bytes[k]) : kind == 2 ? !FEMU_PIPELINE_URL(bytes[k]) :
                                             FEMU_PIPELINE_DIGIT(bytes[k]))))
{
  size_t i = 0U;
  while (i < n)
    _invariant(i <= n && n <= bytes._length && kind >= 1 && kind <= 3)
    _invariant(_forall(size_t k, k < i ==> (kind == 1 ? !FEMU_PIPELINE_STD(bytes[k]) : kind == 2 ? !FEMU_PIPELINE_URL(bytes[k]) :
                                            FEMU_PIPELINE_DIGIT(bytes[k]))))
    _decreases(n - i)
  {
    if (femu_pipeline_digit(bytes[i]) == kind) return i;
    i++;
  }
  return n;
}

static inline bool femu_pipeline_digits_valid(_array const uint8_t *bytes, size_t n)
  _requires(n <= bytes._length)
  _ensures(return == FEMU_PIPELINE_DIGITS_OK(bytes, n))
{
  if (n % 4U == 1U) return false;
  if (femu_pipeline_first_kind(bytes, n, 3U) < n) return false;
  size_t standard = femu_pipeline_first_kind(bytes, n, 1U);
  size_t url = femu_pipeline_first_kind(bytes, n, 2U);
  return standard == n || url == n;
}

#endif
