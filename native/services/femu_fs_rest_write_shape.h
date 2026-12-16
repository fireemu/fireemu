#ifndef FEMU_FS_REST_WRITE_SHAPE_H
#define FEMU_FS_REST_WRITE_SHAPE_H

#include "femu_slice.h"

/* ProtoJSON treats null as absent, except for nullValue itself and for a name that Value does not have. */
static inline bool femu_fs_value_member_present(bool json_null, bool null_counts)
  _ensures(return == (!json_null || null_counts))
{
  return !json_null || null_counts;
}

/* REST oneofs count the members that remain after the JSON nulls are discarded. */
static inline uint32_t femu_fs_rest_oneof_count(bool first, bool second, bool third,
                                               bool fourth, bool fifth, bool sixth)
  _ensures(return <= 6)
  _ensures((return == 0) == (!first && !second && !third && !fourth && !fifth && !sixth))
  _ensures((return == 1) == ((first && !second && !third && !fourth && !fifth && !sixth) ||
                          (!first && second && !third && !fourth && !fifth && !sixth) ||
                          (!first && !second && third && !fourth && !fifth && !sixth) ||
                          (!first && !second && !third && fourth && !fifth && !sixth) ||
                          (!first && !second && !third && !fourth && fifth && !sixth) ||
                          (!first && !second && !third && !fourth && !fifth && sixth)))
{
  return (first ? 1U : 0U) + (second ? 1U : 0U) + (third ? 1U : 0U) +
         (fourth ? 1U : 0U) + (fifth ? 1U : 0U) + (sixth ? 1U : 0U);
}

#endif
