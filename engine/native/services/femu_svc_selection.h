#ifndef FEMU_SVC_SELECTION_H
#define FEMU_SVC_SELECTION_H

#include "femu_fs_value_limits.h"
#include "femu_svc_ascii.h"

/* A missing document is a successful lookup. A stored document is visible only after successful decoding. */
static inline bool femu_svc_load_outcome(bool found, bool decoded, _out bool *exists)
  _ensures(return == (!found || decoded))
  _ensures(*exists == (found && decoded))
{
  *exists = found && decoded;
  return !found || decoded;
}

/* Select a write check before accessing the tagged payload. 0 rejects, 1 accepts, 2 to 6 check vector, timestamp, bytes, array and map respectively. */
static inline uint32_t femu_svc_write_mode(bool present, uint32_t kind, uint32_t depth, bool inside)
  _ensures(return == (!present || depth > 20 ? 0 : kind == 10 ? 2 : kind == 4 ? 3 :
                      kind == 5 || kind == 6 ? 4 : kind == 9 ? (depth < 20 && !inside ? 5 : 0) :
                      kind == 11 ? (depth < 20 ? 6 : 0) : 1))
  _ensures(return >= 5 ==> depth < 20)
{
  if (!present || !femu_fs_value_depth_ok(depth)) return 0U;
  if (kind == 10U) return 2U;
  if (kind == 4U) return 3U;
  if (kind == 5U || kind == 6U) return 4U;
  if (kind == 9U || kind == 11U) {
    if (!femu_fs_container_ok(depth, kind == 9U, inside)) return 0U;
    return kind == 9U ? 5U : 6U;
  }
  return 1U;
}

/* The shared REST parser takes precedence over an empty path or an unpaired collection name. 5 suppresses the text. */
static inline uint32_t femu_svc_document_message(bool rest, bool earlier, bool empty, size_t segments, bool quotable)
  _ensures(return == (rest && earlier ? 1 : empty ? (rest ? 2 : 5) : segments % 2 == 0 ? 0 :
                      quotable ? 3 : rest ? 4 : 5))
{
  if (rest && earlier) return 1U;
  if (empty) return rest ? 2U : 5U;
  if (segments % 2U == 0U) return 0U;
  if (quotable) return 3U;
  return rest ? 4U : 5U;
}

#define FEMU_SVC_DOCUMENTS_SUFFIX \
  (len - slash == 10 && s[slash + 1] == 100 && s[slash + 2] == 111 && s[slash + 3] == 99 && \
   s[slash + 4] == 117 && s[slash + 5] == 109 && s[slash + 6] == 101 && s[slash + 7] == 110 && \
   s[slash + 8] == 116 && s[slash + 9] == 115)

/* Only a printable REST parent may be echoed. A literal documents root gets an additional explanation. */
static inline uint32_t femu_svc_parent_message(_array const uint8_t *s, size_t len, size_t slash, bool rest, bool quotable)
  _requires(slash <= len && len <= s._length)
  _ensures((return != 0) == (rest && quotable && _forall(size_t j, j < len ==> s[j] != 0)))
  _ensures(return != 0 ==> return == (FEMU_SVC_DOCUMENTS_SUFFIX ? 2 : 1))
{
  if (!rest || !quotable || femu_svc_find(s, 0U, len, 0U) != len) return 0U;
  return FEMU_SVC_DOCUMENTS_SUFFIX ? 2U : 1U;
}

#undef FEMU_SVC_DOCUMENTS_SUFFIX
#endif
