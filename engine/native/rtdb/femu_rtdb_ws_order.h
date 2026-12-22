#ifndef FEMU_RTDB_WS_ORDER_H
#define FEMU_RTDB_WS_ORDER_H

#include <stddef.h>

#include "pal.h"

/* C-with-PAL kernel: the order the WebSocket channel tells listeners of one write in. */

/* The sign of comparing two sizes. */
#define FEMU_RTDB_WS_SIGN(a, b) ((a) < (b) ? -1 : ((a) > (b) ? 1 : 0))

/* Deliveries go by group; within the group of path listeners (group 1) by path (`path_cmp`, the sign of comparing the
 * two listened paths, read only there); then by rank, by depth and by registration. */
static inline int femu_rtdb_ws_order(size_t group_a, size_t group_b, int path_cmp, size_t rank_a, size_t rank_b,
                                     size_t depth_a, size_t depth_b, size_t registration_a, size_t registration_b)
  _ensures(return == (group_a != group_b ? FEMU_RTDB_WS_SIGN(group_a, group_b)
                      : (group_a == 1 && path_cmp != 0) ? path_cmp
                      : rank_a != rank_b ? FEMU_RTDB_WS_SIGN(rank_a, rank_b)
                      : depth_a != depth_b ? FEMU_RTDB_WS_SIGN(depth_a, depth_b)
                      : FEMU_RTDB_WS_SIGN(registration_a, registration_b)))
{
  if (group_a != group_b) return group_a < group_b ? -1 : 1;
  if (group_a == 1U && path_cmp != 0) return path_cmp;
  if (rank_a != rank_b) return rank_a < rank_b ? -1 : 1;
  if (depth_a != depth_b) return depth_a < depth_b ? -1 : 1;
  if (registration_a != registration_b) return registration_a < registration_b ? -1 : 1;
  return 0;
}

#endif
