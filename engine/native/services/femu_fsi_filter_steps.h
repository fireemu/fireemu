#ifndef FEMU_FSI_FILTER_STEPS_H
#define FEMU_FSI_FILTER_STEPS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

#define FEMU_FSI_DIFFERENT 12U

/* Only equal tags can compare equal. String, byte and reference values then share the slice comparison. */
static inline uint32_t femu_fsi_value_action(uint32_t left, uint32_t right)
  _ensures(return == (left != right || left > 11 ? 12 : left == 6 || left == 7 ? 5 : left))
{
  if (left != right || left > 11U) return FEMU_FSI_DIFFERENT;
  if (left >= 5U && left <= 7U) return 5U;
  return left;
}

static inline bool femu_fsi_timestamp_equal(int64_t seconds_a, uint32_t nanos_a, int64_t seconds_b, uint32_t nanos_b)
  _ensures(return == (seconds_a == seconds_b && nanos_a == nanos_b))
{
  return seconds_a == seconds_b && nanos_a == nanos_b;
}

#define FEMU_FSI_ATOM_ADD 1U
#define FEMU_FSI_ATOM_CHILDREN 2U

/* A recorded conjunction accepts field atoms and nested ANDs. Capacity applies to emitted atoms only. */
static inline uint32_t femu_fsi_conjunction_step(uint32_t kind, size_t used, size_t capacity)
  _ensures(return == (kind == 0 && used < capacity ? 1 : kind == 2 ? 2 : 0))
{
  if (kind == 2U) return FEMU_FSI_ATOM_CHILDREN;
  return kind == 0U && used < capacity ? FEMU_FSI_ATOM_ADD : 0U;
}

/* Inverse of fsi_map_op on the canonical operator range. Zero is the wire's unspecified operator. */
static inline uint32_t femu_fsi_field_op(int op)
  _ensures(return == (op == 0 ? 5 : op == 1 ? 6 : op == 2 ? 1 : op == 3 ? 2 : op == 4 ? 3 :
                      op == 5 ? 4 : op == 6 ? 7 : op == 7 ? 8 : op == 8 ? 9 : op == 9 ? 10 : 0))
{
  if (op < 0 || op > 9) return 0U;
  if (op < 2) return (uint32_t)op + 5U;
  if (op < 6) return (uint32_t)op - 1U;
  return (uint32_t)op + 1U;
}

/* The two unary pairs have the opposite order in the wire and canonical representations. */
static inline uint32_t femu_fsi_unary_op(int op)
  _ensures(return == (op == 0 ? 3 : op == 1 ? 2 : op == 2 ? 5 : op == 3 ? 4 : 0))
{
  if (op == 0) return 3U;
  if (op == 1) return 2U;
  if (op == 2) return 5U;
  return op == 3 ? 4U : 0U;
}

/* A not-equal filter yields two ranges. NOT_IN yields one more range than the number of excluded operands. */
static inline size_t femu_fsi_scan_count(size_t scans, int op, size_t omitted)
  _ensures(op == 1 ==> (_specint)return == (_specint)_inline_pulse(SizeT.v (Pulse.Lib.C.SizeT.mul_wrap $(scans) 2sz)))
  _ensures(op == 9 ==> (_specint)return == (_specint)_inline_pulse(SizeT.v (Pulse.Lib.C.SizeT.mul_wrap $(scans) (Pulse.Lib.C.SizeT.add_wrap $(omitted) 1sz))))
  _ensures(op != 1 && op != 9 ==> return == scans)
{
  if (op == 1) return scans * 2U;
  if (op == 9) return scans * (omitted + 1U);
  return scans;
}

/* Observed COUNT queries have exactly one aggregate and no upper bound. */
static inline bool fsi_count_only(size_t count, uint32_t kind, bool bounded)
  _ensures(return == (count == 1 && kind == 0 && !bounded))
{
  return count == 1U && kind == 0U && !bounded;
}

#define FEMU_FSI_RECORDED_IN 1U
#define FEMU_FSI_RECORDED_NULL 2U
#define FEMU_FSI_RECORDED_PAIR 3U

/* Non-ordinary equality cases require a singleton IN, IS_NULL, or two OR branches on the same field. */
static inline uint32_t femu_fsi_recorded_equality(uint32_t kind, int op, size_t children)
  _ensures(return == (kind == 0 && op == 7 ? 1 : kind == 1 && op == 0 ? 2 : kind == 3 && children == 2 ? 3 : 0))
{
  if (kind == 0U && op == 7) return FEMU_FSI_RECORDED_IN;
  if (kind == 1U && op == 0) return FEMU_FSI_RECORDED_NULL;
  if (kind == 3U && children == 2U) return FEMU_FSI_RECORDED_PAIR;
  return 0U;
}

#endif
