#ifndef FEMU_FS_PATH_POLICY_H
#define FEMU_FS_PATH_POLICY_H

#include "femu_svc_ascii.h"
#include "femu_fs_request_policy.h"

/* The two literal byte strings are /v1/projects/ and /databases/. */
#define FEMU_FS_PROJECTS_BYTES(p) \
  ((p)[0] == 47 && (p)[1] == 118 && (p)[2] == 49 && (p)[3] == 47 && (p)[4] == 112 && \
   (p)[5] == 114 && (p)[6] == 111 && (p)[7] == 106 && (p)[8] == 101 && (p)[9] == 99 && \
   (p)[10] == 116 && (p)[11] == 115 && (p)[12] == 47)
#define FEMU_FS_DATABASE_BYTES(p, i) \
  ((p)[i] == 47 && (p)[(i) + 1U] == 100 && (p)[(i) + 2U] == 97 && (p)[(i) + 3U] == 116 && \
   (p)[(i) + 4U] == 97 && (p)[(i) + 5U] == 98 && (p)[(i) + 6U] == 97 && (p)[(i) + 7U] == 115 && \
   (p)[(i) + 8U] == 101 && (p)[(i) + 9U] == 115 && (p)[(i) + 10U] == 47)

static inline bool http_request_is_firestore(_array const uint8_t *path, size_t len)
  _requires(len <= path._length)
  _ensures(return == (len > 24 && FEMU_FS_PROJECTS_BYTES(path) &&
    _exists(size_t i, i >= 13 && (_specint)i + 11 < (_specint)len &&
      _forall(size_t j, (j >= 13 && j < i) ==> path[j] != 47) && FEMU_FS_DATABASE_BYTES(path, i))))
{
  if (len <= 24U || !FEMU_FS_PROJECTS_BYTES(path)) return false;
  size_t at = femu_svc_find(path, 13U, len, 47U);
  if (!femu_fs_database_suffix(len, at, 11U)) return false;
  return FEMU_FS_DATABASE_BYTES(path, at);
}

#undef FEMU_FS_PROJECTS_BYTES
#undef FEMU_FS_DATABASE_BYTES
#endif
