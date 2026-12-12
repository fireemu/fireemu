#ifndef FEMU_LISTEN_QUERY_H
#define FEMU_LISTEN_QUERY_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "pal.h"

#define FEMU_QUERY_BAD_PARENT 0U
#define FEMU_QUERY_FOREIGN_PARENT 1U
#define FEMU_QUERY_MISSING 2U
#define FEMU_QUERY_MULTIPLE 3U
#define FEMU_QUERY_DIRECT 4U
#define FEMU_QUERY_DESCENDANTS 5U

/* An omitted collection selector spans all descendants. A single empty selector spans direct children only. */
static inline uint32_t femu_listen_query_scope(bool parent_valid, bool same_project, bool same_database,
                                              bool structured, size_t selectors, bool descendants)
  _ensures(!parent_valid ==> return == 0)
  _ensures((parent_valid && (!same_project || !same_database)) ==> return == 1)
  _ensures((parent_valid && same_project && same_database) ==>
      (!structured ? return == 2 : (selectors > 1 ? return == 3 :
          (selectors == 1 && !descendants ? return == 4 : return == 5))))
{
  if (!parent_valid) return FEMU_QUERY_BAD_PARENT;
  if (!same_project || !same_database) return FEMU_QUERY_FOREIGN_PARENT;
  if (!structured) return FEMU_QUERY_MISSING;
  if (selectors > 1U) return FEMU_QUERY_MULTIPLE;
  if (selectors == 0U || descendants) return FEMU_QUERY_DESCENDANTS;
  return FEMU_QUERY_DIRECT;
}

#endif
