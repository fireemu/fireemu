#ifndef FEMU_FS_PARTITION_REQUEST_H
#define FEMU_FS_PARTITION_REQUEST_H

#include "femu_clock.h"
#include "femu_fs_partition_policy.h"

/* A PartitionQuery request, decoded from either transport. The precheck reads lengths and flags without following the borrowed slices. */
typedef struct _plain {
  femu_slice_t parent_rel; /* Empty: the database root; anything else is an ancestor query */
  bool has_query;
  int64_t count;
  femu_slice_t page_token;
  int64_t page_size;
  bool has_read_time;
  femu_i128_t read_time;
} fs_partition_req_t;

/* A non-null diagnostic blocks the request before inspecting the structured query. */
static inline const char *fs_partition_precheck(const fs_partition_req_t *req)
  _ensures((return == NULL) == (req->parent_rel.len == 0 && req->has_query && req->count > 0 && req->page_size >= 0))
{
  switch (femu_fs_partition_precheck(req->parent_rel.len != 0U, req->has_query, req->count, req->page_size)) {
    case FEMU_PARTITION_ANCESTOR: return "Ancestor queries are not supported.";
    case FEMU_PARTITION_NO_QUERY: return "Query is required.";
    case FEMU_PARTITION_BAD_COUNT: return "Partition count must be greater than zero.";
    case FEMU_PARTITION_BAD_SIZE: return "Page size must be nonnegative.";
    default: return NULL;
  }
}

#endif
