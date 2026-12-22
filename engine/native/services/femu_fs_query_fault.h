#ifndef FEMU_FS_QUERY_FAULT_H
#define FEMU_FS_QUERY_FAULT_H

#include <stdbool.h>
#include <stdint.h>
#include "pal.h"

/* A grammar fault, a segment validation fault, or the decoded path length limit. */
typedef enum {
  FS_FP_OK = 0, FS_FP_EMPTY, FS_FP_EMPTY_SEGMENT, FS_FP_UNQUOTED, FS_FP_UNTERMINATED,
  FS_FP_CONTROL, FS_FP_RESERVED, FS_FP_SEGMENT_TOO_LONG, FS_FP_TOO_LONG
} fs_fp_fault_kind_t;

/* All three byte or segment counts originate from size_t. Fixed widths keep the record layout portable in PAL. */
typedef struct {
  fs_fp_fault_kind_t kind;
  uint64_t segment;
  uint64_t offset;
  uint64_t bytes;
} fs_fp_fault_t;

/* Proof group: fault */

/* A failed scan returns false with the entire first diagnostic copied to the caller. */
static inline bool fs_fp_fail(_out fs_fp_fault_t *fault, fs_fp_fault_t value)
  _ensures(!return && fault->kind == value.kind && fault->segment == value.segment &&
           fault->offset == value.offset && fault->bytes == value.bytes)
{
  *fault = value;
  return false;
}

#endif
