#ifndef FEMU_SIMD_SCAN_H
#define FEMU_SIMD_SCAN_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "pal.h"

/* The scalar scans of 16 bytes, proved; every backend below is equal to them (`verification/smt/verify_simd_equiv.smt2`,
 * `verification/pequiv.json`), and the scalar build uses them as they are. */
#define FEMU_SCAN_CR_OR_LF(b) ((b) == 13 || (b) == 10)
#define FEMU_SCAN_CTL_OR_NON_ASCII(b) ((b) < 32 || (b) >= 127)
#define FEMU_SCAN_NON_ASCII(b) ((b) >= 128)
#define FEMU_SCAN_ZERO_OR_SLASH(b) ((b) == 0 || (b) == 47)
#define FEMU_SCAN_JSON_SPECIAL(b) ((b) < 32 || (b) == 34 || (b) == 92)
#define FEMU_SCAN_STRICT_CTL(b) ((b) < 32 || (b) == 127)
#define FEMU_SCAN_HEADER_CTL(b) (((b) < 32 && (b) != 9) || (b) == 127)
#define FEMU_SCAN_JSON_ASCII_SPECIAL(b) ((b) < 32 || (b) == 34 || (b) == 92 || (b) >= 128)

static inline uint32_t femu_scalar_first_non_ascii16(_array const uint8_t *p)
  _requires(p._length >= 16)
  _ensures(return <= 16 && (return < 16 ==> FEMU_SCAN_NON_ASCII(p[return])))
  _ensures(_forall(uint32_t j, j < return ==> !FEMU_SCAN_NON_ASCII(p[j])))
{
  uint32_t i = 0U;
  while (i < 16U)
    _invariant(i <= 16 && p._length >= 16)
    _invariant(_forall(uint32_t j, j < i ==> !FEMU_SCAN_NON_ASCII(p[j])))
    _decreases(16 - i)
  {
    if (FEMU_SCAN_NON_ASCII(p[i])) return i;
    i = i + 1U;
  }
  return 16U;
}

#define FEMU_SCAN_AUTHORITY_END(b) ((b) == 47 || (b) == 63 || (b) == 64)
static inline uint32_t femu_scalar_first_authority_end16(_array const uint8_t *p)
  _requires(p._length >= 16)
  _ensures(return <= 16 && (return < 16 ==> FEMU_SCAN_AUTHORITY_END(p[return])))
  _ensures(_forall(uint32_t j, j < return ==> !FEMU_SCAN_AUTHORITY_END(p[j])))
{
  uint32_t i = 0U;
  while (i < 16U)
    _invariant(i <= 16 && p._length >= 16)
    _invariant(_forall(uint32_t j, j < i ==> !FEMU_SCAN_AUTHORITY_END(p[j])))
    _decreases(16 - i)
  {
    if (FEMU_SCAN_AUTHORITY_END(p[i])) return i;
    i = i + 1U;
  }
  return 16U;
}

static inline uint32_t femu_scalar_first_zero16(_array const uint8_t *p)
  _requires(p._length >= 16)
  _ensures(return <= 16 && (return < 16 ==> p[return] == 0))
  _ensures(_forall(uint32_t j, j < return ==> p[j] != 0))
{
  uint32_t i = 0U;
  while (i < 16U)
    _invariant(i <= 16 && p._length >= 16)
    _invariant(_forall(uint32_t j, j < i ==> p[j] != 0))
    _decreases(16 - i)
  {
    if (p[i] == 0U) return i;
    i = i + 1U;
  }
  return 16U;
}

static inline uint32_t femu_scalar_first_zero_or_slash16(_array const uint8_t *p)
  _requires(p._length >= 16)
  _ensures(return <= 16 && (return < 16 ==> FEMU_SCAN_ZERO_OR_SLASH(p[return])))
  _ensures(_forall(uint32_t j, j < return ==> !FEMU_SCAN_ZERO_OR_SLASH(p[j])))
{
  uint32_t i = 0U;
  while (i < 16U)
    _invariant(i <= 16 && p._length >= 16)
    _invariant(_forall(uint32_t j, j < i ==> !FEMU_SCAN_ZERO_OR_SLASH(p[j])))
    _decreases(16 - i)
  {
    if (FEMU_SCAN_ZERO_OR_SLASH(p[i])) return i;
    i = i + 1U;
  }
  return 16U;
}

static inline uint32_t femu_scalar_first_cr_or_lf16(_array const uint8_t *p)
  _requires(p._length >= 16)
  _ensures(return <= 16 && (return < 16 ==> FEMU_SCAN_CR_OR_LF(p[return])))
  _ensures(_forall(uint32_t j, j < return ==> !FEMU_SCAN_CR_OR_LF(p[j])))
{
  uint32_t i = 0U;
  while (i < 16U)
    _invariant(i <= 16 && p._length >= 16)
    _invariant(_forall(uint32_t j, j < i ==> !FEMU_SCAN_CR_OR_LF(p[j])))
    _decreases(16 - i)
  {
    if (FEMU_SCAN_CR_OR_LF(p[i])) return i;
    i = i + 1U;
  }
  return 16U;
}

static inline uint32_t femu_scalar_first_json_special16(_array const uint8_t *p)
  _requires(p._length >= 16)
  _ensures(return <= 16 && (return < 16 ==> FEMU_SCAN_JSON_SPECIAL(p[return])))
  _ensures(_forall(uint32_t j, j < return ==> !FEMU_SCAN_JSON_SPECIAL(p[j])))
{
  uint32_t i = 0U;
  while (i < 16U)
    _invariant(i <= 16 && p._length >= 16)
    _invariant(_forall(uint32_t j, j < i ==> !FEMU_SCAN_JSON_SPECIAL(p[j])))
    _decreases(16 - i)
  {
    if (FEMU_SCAN_JSON_SPECIAL(p[i])) return i;
    i = i + 1U;
  }
  return 16U;
}

static inline uint32_t femu_scalar_any_strict_ctl16(_array const uint8_t *p)
  _requires(p._length >= 16)
  _ensures((return == 0 || return == 1) && ((return != 0) == _exists(uint32_t j, j < 16 && FEMU_SCAN_STRICT_CTL(p[j]))))
{
  uint32_t i = 0U;
  while (i < 16U)
    _invariant(i <= 16 && p._length >= 16)
    _invariant(!_exists(uint32_t j, j < i && FEMU_SCAN_STRICT_CTL(p[j])))
    _decreases(16 - i)
  {
    if (FEMU_SCAN_STRICT_CTL(p[i])) return 1U;
    i = i + 1U;
  }
  return 0U;
}

static inline uint32_t femu_scalar_any_ctl_or_non_ascii16(_array const uint8_t *p)
  _requires(p._length >= 16)
  _ensures((return == 0 || return == 1) && ((return != 0) == _exists(uint32_t j, j < 16 && FEMU_SCAN_CTL_OR_NON_ASCII(p[j]))))
{
  uint32_t i = 0U;
  while (i < 16U)
    _invariant(i <= 16 && p._length >= 16)
    _invariant(!_exists(uint32_t j, j < i && FEMU_SCAN_CTL_OR_NON_ASCII(p[j])))
    _decreases(16 - i)
  {
    if (FEMU_SCAN_CTL_OR_NON_ASCII(p[i])) return 1U;
    i = i + 1U;
  }
  return 0U;
}

static inline uint32_t femu_scalar_any_header_ctl16(_array const uint8_t *p)
  _requires(p._length >= 16)
  _ensures((return == 0 || return == 1) && ((return != 0) == _exists(uint32_t j, j < 16 && FEMU_SCAN_HEADER_CTL(p[j]))))
{
  uint32_t i = 0U;
  while (i < 16U)
    _invariant(i <= 16 && p._length >= 16)
    _invariant(!_exists(uint32_t j, j < i && FEMU_SCAN_HEADER_CTL(p[j])))
    _decreases(16 - i)
  {
    if (FEMU_SCAN_HEADER_CTL(p[i])) return 1U;
    i = i + 1U;
  }
  return 0U;
}

static inline uint32_t femu_scalar_any_json_ascii_special16(_array const uint8_t *p)
  _requires(p._length >= 16)
  _ensures((return == 0 || return == 1) && ((return != 0) == _exists(uint32_t j, j < 16 && FEMU_SCAN_JSON_ASCII_SPECIAL(p[j]))))
{
  uint32_t i = 0U;
  while (i < 16U)
    _invariant(i <= 16 && p._length >= 16)
    _invariant(!_exists(uint32_t j, j < i && FEMU_SCAN_JSON_ASCII_SPECIAL(p[j])))
    _decreases(16 - i)
  {
    if (FEMU_SCAN_JSON_ASCII_SPECIAL(p[i])) return 1U;
    i = i + 1U;
  }
  return 0U;
}

#ifndef C2PULSE

#if !defined(FEMU_SCALAR_SCANS) && !defined(C2PULSE) && defined(__aarch64__) && \
    !defined(__AARCH64EB__) && (!defined(__BYTE_ORDER__) || (__BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__))
#include <arm_neon.h>
#define FEMU_SIMD_BACKEND_NEON 1
#elif !defined(FEMU_SCALAR_SCANS) && !defined(C2PULSE) && defined(__x86_64__) && defined(__SSE2__)
#include <emmintrin.h>
#define FEMU_SIMD_BACKEND_SSE2 1
#endif

/*
 * Return index in [0..15] of the first byte >= 0x80 in `p[0..15]`, or 16 if all 16 bytes are ASCII.
 * Verified bit-exact across NEON, SSE2, and scalar in `verification/smt/verify_simd_equiv.smt2`.
 */
static inline uint32_t femu_simd_first_non_ascii16(const uint8_t *p) {
#if defined(FEMU_SIMD_BACKEND_NEON)
  uint8x16_t v = vld1q_u8(p);
  uint8x16_t msb = vcltq_s8(vreinterpretq_s8_u8(v), vdupq_n_s8(0));
  uint8x8_t narrowed = vshrn_n_u16(vreinterpretq_u16_u8(msb), 4);
  uint64_t mask = vget_lane_u64(vreinterpret_u64_u8(narrowed), 0);
  return mask == 0ULL ? 16U : (uint32_t)(__builtin_ctzll(mask) >> 2);
#elif defined(FEMU_SIMD_BACKEND_SSE2)
  __m128i v = _mm_loadu_si128((const __m128i_u *)p);
  int mask = _mm_movemask_epi8(v);
  return mask == 0 ? 16U : (uint32_t)__builtin_ctz((unsigned int)mask);
#else
  return femu_scalar_first_non_ascii16(p);
#endif
}

/*
 * Return index in [0..15] of the first NUL (0x00) byte in `p[0..15]`, or 16 if none.
 * Used for zero-escaped memcomparable string/bytes encoding.
 */
static inline uint32_t femu_simd_first_zero16(const uint8_t *p) {
#if defined(FEMU_SIMD_BACKEND_NEON)
  uint8x16_t v = vld1q_u8(p);
  uint8x16_t hits = vceqzq_u8(v);
  uint8x8_t narrowed = vshrn_n_u16(vreinterpretq_u16_u8(hits), 4);
  uint64_t mask = vget_lane_u64(vreinterpret_u64_u8(narrowed), 0);
  return mask == 0ULL ? 16U : (uint32_t)(__builtin_ctzll(mask) >> 2);
#elif defined(FEMU_SIMD_BACKEND_SSE2)
  __m128i v = _mm_loadu_si128((const __m128i_u *)p);
  __m128i hits = _mm_cmpeq_epi8(v, _mm_setzero_si128());
  int mask = _mm_movemask_epi8(hits);
  return mask == 0 ? 16U : (uint32_t)__builtin_ctz((unsigned int)mask);
#else
  return femu_scalar_first_zero16(p);
#endif
}

/*
 * Return index in [0..15] of the first NUL (0x00) or '/' (0x2F) byte in `p[0..15]`, or 16 if none.
 * Used for Firestore Reference segment-wise memcomparable encoding and resource path scanning.
 */
static inline uint32_t femu_simd_first_zero_or_slash16(const uint8_t *p) {
#if defined(FEMU_SIMD_BACKEND_NEON)
  uint8x16_t v = vld1q_u8(p);
  uint8x16_t hits = vorrq_u8(vceqzq_u8(v), vceqq_u8(v, vdupq_n_u8(0x2FU)));
  uint8x8_t narrowed = vshrn_n_u16(vreinterpretq_u16_u8(hits), 4);
  uint64_t mask = vget_lane_u64(vreinterpret_u64_u8(narrowed), 0);
  return mask == 0ULL ? 16U : (uint32_t)(__builtin_ctzll(mask) >> 2);
#elif defined(FEMU_SIMD_BACKEND_SSE2)
  __m128i v = _mm_loadu_si128((const __m128i_u *)p);
  __m128i hits = _mm_or_si128(_mm_cmpeq_epi8(v, _mm_setzero_si128()),
                              _mm_cmpeq_epi8(v, _mm_set1_epi8(0x2F)));
  int mask = _mm_movemask_epi8(hits);
  return mask == 0 ? 16U : (uint32_t)__builtin_ctz((unsigned int)mask);
#else
  return femu_scalar_first_zero_or_slash16(p);
#endif
}

static inline uint32_t femu_simd_first_cr_or_lf16(const uint8_t *p) {
#if defined(FEMU_SIMD_BACKEND_NEON)
  uint8x16_t v = vld1q_u8(p);
  uint8x16_t hits = vorrq_u8(vceqq_u8(v, vdupq_n_u8(10U)), vceqq_u8(v, vdupq_n_u8(13U)));
  uint8x8_t narrowed = vshrn_n_u16(vreinterpretq_u16_u8(hits), 4);
  uint64_t mask = vget_lane_u64(vreinterpret_u64_u8(narrowed), 0);
  return mask == 0ULL ? 16U : (uint32_t)(__builtin_ctzll(mask) >> 2);
#elif defined(FEMU_SIMD_BACKEND_SSE2)
  __m128i v = _mm_loadu_si128((const __m128i_u *)p);
  __m128i hits = _mm_or_si128(_mm_cmpeq_epi8(v, _mm_set1_epi8(10)),
                              _mm_cmpeq_epi8(v, _mm_set1_epi8(13)));
  int mask = _mm_movemask_epi8(hits);
  return mask == 0 ? 16U : (uint32_t)__builtin_ctz((unsigned int)mask);
#else
  return femu_scalar_first_cr_or_lf16(p);
#endif
}

static inline uint32_t femu_simd_first_authority_end16(const uint8_t *p) {
#if defined(FEMU_SIMD_BACKEND_NEON)
  uint8x16_t v = vld1q_u8(p);
  uint8x16_t hits = vorrq_u8(vceqq_u8(v, vdupq_n_u8(47U)), vcleq_u8(vsubq_u8(v, vdupq_n_u8(63U)), vdupq_n_u8(1U)));
  uint8x8_t narrowed = vshrn_n_u16(vreinterpretq_u16_u8(hits), 4);
  uint64_t mask = vget_lane_u64(vreinterpret_u64_u8(narrowed), 0);
  return mask == 0ULL ? 16U : (uint32_t)(__builtin_ctzll(mask) >> 2);
#else
  return femu_scalar_first_authority_end16(p);
#endif
}

/*
 * Return index in [0..15] of the first JSON string special byte in `p[0..15]`:
 * raw control character (`< 0x20`), `"` (`0x22`), or `\` (`0x5C`), or 16 if none.
 * Proved bit-exact across NEON, SSE2, and scalar in `verification/smt/verify_simd_equiv.smt2`.
 */
static inline uint32_t femu_simd_first_json_special16(const uint8_t *p) {
#if defined(FEMU_SIMD_BACKEND_NEON)
  uint8x16_t v = vld1q_u8(p);
  uint8x16_t ctrl = vcltq_u8(v, vdupq_n_u8(0x20U));
  uint8x16_t quot = vceqq_u8(v, vdupq_n_u8(0x22U));
  uint8x16_t bsls = vceqq_u8(v, vdupq_n_u8(0x5CU));
  uint8x16_t hits = vorrq_u8(ctrl, vorrq_u8(quot, bsls));
  uint8x8_t narrowed = vshrn_n_u16(vreinterpretq_u16_u8(hits), 4);
  uint64_t mask = vget_lane_u64(vreinterpret_u64_u8(narrowed), 0);
  return mask == 0ULL ? 16U : (uint32_t)(__builtin_ctzll(mask) >> 2);
#elif defined(FEMU_SIMD_BACKEND_SSE2)
  __m128i v = _mm_loadu_si128((const __m128i_u *)p);
  /* Unsigned `b < 0x20` holds iff `(b & 0xE0) == 0` */
  __m128i ctrl = _mm_cmpeq_epi8(_mm_and_si128(v, _mm_set1_epi8((char)0xE0)), _mm_setzero_si128());
  __m128i quot = _mm_cmpeq_epi8(v, _mm_set1_epi8(0x22));
  __m128i bsls = _mm_cmpeq_epi8(v, _mm_set1_epi8(0x5C));
  __m128i hits = _mm_or_si128(ctrl, _mm_or_si128(quot, bsls));
  int mask = _mm_movemask_epi8(hits);
  return mask == 0 ? 16U : (uint32_t)__builtin_ctz((unsigned int)mask);
#else
  return femu_scalar_first_json_special16(p);
#endif
}

/*
 * Whether there is a hit at all: `femu_simd_first_*16(p) != 16U`. `verification/pequiv.json` proves the NEON, SSE2 and
 * scalar forms equal. The NEON forms were found by pulse-superopt (`make superopt`).
 * On a hit a caller takes the place from `femu_simd_first_*16`; looking for it byte by byte made JSON slower.
 */
static inline uint32_t femu_simd_any_non_ascii16(const uint8_t *p) {
#if !defined(FEMU_SCALAR_SCANS) && !defined(C2PULSE) && \
    (!defined(__BYTE_ORDER__) || (__BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__)) && \
    (defined(__aarch64__) || defined(__x86_64__))
  uint64_t lo, hi;
  memcpy(&lo, p, 8U);
  memcpy(&hi, p + 8U, 8U);
  return (((lo | hi) & 0x8080808080808080ULL) != 0ULL) ? 1U : 0U;
#else
  return femu_simd_first_non_ascii16(p) != 16U ? 1U : 0U;
#endif
}

static inline uint32_t femu_simd_any_zero16(const uint8_t *p) {
#if defined(FEMU_SIMD_BACKEND_NEON)
  uint8x16_t v = vld1q_u8(p);
  return vmaxvq_u8(vceqzq_u8(v)) != 0U ? 1U : 0U;
#elif defined(FEMU_SIMD_BACKEND_SSE2)
  __m128i v = _mm_loadu_si128((const __m128i_u *)p);
  return _mm_movemask_epi8(_mm_cmpeq_epi8(v, _mm_setzero_si128())) != 0 ? 1U : 0U;
#else
  return femu_simd_first_zero16(p) != 16U ? 1U : 0U;
#endif
}

static inline uint32_t femu_simd_any_zero_or_slash16(const uint8_t *p) {
#if defined(FEMU_SIMD_BACKEND_NEON)
  uint8x16_t v = vld1q_u8(p);
  uint8x16_t hits = vorrq_u8(vceqzq_u8(v), vceqq_u8(v, vdupq_n_u8(0x2FU)));
  return vmaxvq_u8(hits) != 0U ? 1U : 0U;
#elif defined(FEMU_SIMD_BACKEND_SSE2)
  __m128i v = _mm_loadu_si128((const __m128i_u *)p);
  __m128i hits = _mm_or_si128(_mm_cmpeq_epi8(v, _mm_setzero_si128()),
                              _mm_cmpeq_epi8(v, _mm_set1_epi8(0x2F)));
  return _mm_movemask_epi8(hits) != 0 ? 1U : 0U;
#else
  return femu_simd_first_zero_or_slash16(p) != 16U ? 1U : 0U;
#endif
}

static inline uint32_t femu_simd_any_json_special16(const uint8_t *p) {
#if defined(FEMU_SIMD_BACKEND_NEON)
  uint8x16_t v = vld1q_u8(p);
  uint8x16_t ctrl = vcltq_u8(v, vdupq_n_u8(0x20U));
  uint8x16_t quot = vceqq_u8(v, vdupq_n_u8(0x22U));
  uint8x16_t bsls = vceqq_u8(v, vdupq_n_u8(0x5CU));
  return vmaxvq_u8(vorrq_u8(ctrl, vorrq_u8(quot, bsls))) != 0U ? 1U : 0U;
#elif defined(FEMU_SIMD_BACKEND_SSE2)
  __m128i v = _mm_loadu_si128((const __m128i_u *)p);
  __m128i ctrl = _mm_cmpeq_epi8(_mm_and_si128(v, _mm_set1_epi8((char)0xE0)), _mm_setzero_si128());
  __m128i quot = _mm_cmpeq_epi8(v, _mm_set1_epi8(0x22));
  __m128i bsls = _mm_cmpeq_epi8(v, _mm_set1_epi8(0x5C));
  return _mm_movemask_epi8(_mm_or_si128(ctrl, _mm_or_si128(quot, bsls))) != 0 ? 1U : 0U;
#else
  return femu_simd_first_json_special16(p) != 16U ? 1U : 0U;
#endif
}

/* Whether any byte in `p[0..15]` is a strict control character (`< 0x20` or `0x7F`).
 * NEON form found and proved by pulse-superopt v2.2.2; NEON, SSE2, and scalar are proved equal in `verification/pequiv.json`. */
static inline uint32_t femu_simd_any_strict_ctl16(const uint8_t *p) {
#if defined(FEMU_SIMD_BACKEND_NEON)
  uint8x16_t v = vld1q_u8(p);
  uint8x16_t hits = vorrq_u8(vcltq_u8(v, vdupq_n_u8(32U)), vceqq_u8(v, vdupq_n_u8(127U)));
  return vmaxvq_u32(vreinterpretq_u32_u8(hits)) != 0U ? 1U : 0U;
#elif defined(FEMU_SIMD_BACKEND_SSE2)
  __m128i v = _mm_loadu_si128((const __m128i_u *)p);
  __m128i ctrl = _mm_cmpeq_epi8(_mm_and_si128(v, _mm_set1_epi8((char)0xE0)), _mm_setzero_si128());
  __m128i del = _mm_cmpeq_epi8(v, _mm_set1_epi8(127));
  return _mm_movemask_epi8(_mm_or_si128(ctrl, del)) != 0 ? 1U : 0U;
#else
  return femu_scalar_any_strict_ctl16(p);
#endif
}

static inline uint32_t femu_simd_any_ctl_or_non_ascii16(const uint8_t *p) {
#if defined(FEMU_SIMD_BACKEND_NEON)
  uint8x16_t v = vld1q_u8(p);
  uint8x16_t hits = vcleq_u8(vsubq_u8(v, vdupq_n_u8(127U)), vdupq_n_u8(160U));
  return vmaxvq_u32(vreinterpretq_u32_u8(hits)) != 0U ? 1U : 0U;
#elif defined(FEMU_SIMD_BACKEND_SSE2)
  __m128i v = _mm_loadu_si128((const __m128i_u *)p);
  __m128i ctrl = _mm_cmpgt_epi8(_mm_set1_epi8(32), v);
  __m128i del = _mm_cmpeq_epi8(v, _mm_set1_epi8(127));
  return _mm_movemask_epi8(_mm_or_si128(ctrl, del)) != 0 ? 1U : 0U;
#else
  return femu_scalar_any_ctl_or_non_ascii16(p);
#endif
}

/* Whether any byte in `p[0..15]` is an HTTP header control character (`(< 0x20 && != '\t')` or `0x7F`).
 * NEON two-nibble LUT form found and proved by pulse-superopt v2.2.2; NEON, SSE2, and scalar are proved equal in `verification/pequiv.json`. */
static inline uint32_t femu_simd_any_header_ctl16(const uint8_t *p) {
#if defined(FEMU_SIMD_BACKEND_NEON)
  uint8x16_t v = vld1q_u8(p);
  static const uint8_t lo_lut[16] = {3U, 3U, 3U, 3U, 3U, 3U, 3U, 3U, 3U, 2U, 3U, 3U, 3U, 3U, 3U, 7U};
  static const uint8_t hi_lut[16] = {1U, 2U, 0U, 0U, 0U, 0U, 0U, 4U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U};
  uint8x16_t mlo = vqtbl1q_u8(vld1q_u8(lo_lut), vandq_u8(v, vdupq_n_u8(0x0FU)));
  uint8x16_t mhi = vqtbl1q_u8(vld1q_u8(hi_lut), vshrq_n_u8(v, 4));
  uint8x16_t hits = vtstq_u8(mlo, mhi);
  uint8x8_t narrowed = vshrn_n_u16(vreinterpretq_u16_u8(hits), 4);
  uint64_t mask = vget_lane_u64(vreinterpret_u64_u8(narrowed), 0);
  return mask != 0ULL ? 1U : 0U;
#elif defined(FEMU_SIMD_BACKEND_SSE2)
  __m128i v = _mm_loadu_si128((const __m128i_u *)p);
  __m128i ctrl = _mm_cmpeq_epi8(_mm_and_si128(v, _mm_set1_epi8((char)0xE0)), _mm_setzero_si128());
  __m128i tab = _mm_cmpeq_epi8(v, _mm_set1_epi8(9));
  __m128i del = _mm_cmpeq_epi8(v, _mm_set1_epi8(127));
  return _mm_movemask_epi8(_mm_or_si128(_mm_andnot_si128(tab, ctrl), del)) != 0 ? 1U : 0U;
#else
  return femu_scalar_any_header_ctl16(p);
#endif
}

/* Whether any byte in `p[0..15]` is non-ASCII (`>= 0x80`) or a JSON string special byte (`< 0x20`, `"`, `\`).
 * Signed int8 `< 32` tests `b < 32 || b >= 128` in one instruction without LUT loads.
 * NEON, SSE2, and scalar are proved bit-exact equal in `verification/pequiv.json`. */
static inline uint32_t femu_simd_any_json_ascii_special16(const uint8_t *p) {
#if defined(FEMU_SIMD_BACKEND_NEON)
  uint8x16_t v = vld1q_u8(p);
  uint8x16_t ctrl_or_hi = vcltq_s8(vreinterpretq_s8_u8(v), vdupq_n_s8(32));
  uint8x16_t quot = vceqq_u8(v, vdupq_n_u8(34U));
  uint8x16_t bsls = vceqq_u8(v, vdupq_n_u8(92U));
  uint8x16_t hits = vorrq_u8(ctrl_or_hi, vorrq_u8(quot, bsls));
  return vmaxvq_u32(vreinterpretq_u32_u8(hits)) != 0U ? 1U : 0U;
#elif defined(FEMU_SIMD_BACKEND_SSE2)
  __m128i v = _mm_loadu_si128((const __m128i_u *)p);
  __m128i ctrl_or_hi = _mm_cmpgt_epi8(_mm_set1_epi8(32), v);
  __m128i quot = _mm_cmpeq_epi8(v, _mm_set1_epi8(34));
  __m128i bsls = _mm_cmpeq_epi8(v, _mm_set1_epi8(92));
  return _mm_movemask_epi8(_mm_or_si128(ctrl_or_hi, _mm_or_si128(quot, bsls))) != 0 ? 1U : 0U;
#else
  return femu_scalar_any_json_ascii_special16(p);
#endif
}

#endif /* !C2PULSE */

#endif
