#ifndef FEMU_SVC_NAMES_H
#define FEMU_SVC_NAMES_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* The first byte after "projects/", or zero if the prefix is missing. */
static inline size_t femu_svc_projects_prefix(_array const uint8_t *s, size_t len)
  _requires(len <= s._length)
  _ensures(return == (len >= 9 && s[0] == 112 && s[1] == 114 && s[2] == 111 && s[3] == 106 &&
                      s[4] == 101 && s[5] == 99 && s[6] == 116 && s[7] == 115 && s[8] == 47 ? 9 : 0))
  _ensures(return <= len)
{
  if (len < 9U || s[0] != 112U || s[1] != 114U || s[2] != 111U || s[3] != 106U ||
      s[4] != 101U || s[5] != 99U || s[6] != 116U || s[7] != 115U || s[8] != 47U) return 0U;
  return 9U;
}

#define FEMU_SVC_MARKER(at, docs) \
  (s[at] == 47 && s[(at) + 1] == 100 && s[(at) + 10] == 47 && \
    ((docs) ? (s[(at) + 2] == 111 && s[(at) + 3] == 99 && s[(at) + 4] == 117 && s[(at) + 5] == 109 && \
               s[(at) + 6] == 101 && s[(at) + 7] == 110 && s[(at) + 8] == 116 && s[(at) + 9] == 115) : \
              (s[(at) + 2] == 97 && s[(at) + 3] == 116 && s[(at) + 4] == 97 && s[(at) + 5] == 98 && \
               s[(at) + 6] == 97 && s[(at) + 7] == 115 && s[(at) + 8] == 101 && s[(at) + 9] == 115)))

/* Both "/databases/" and "/documents/" occupy eleven bytes. */
static inline bool femu_svc_marker_at(_array const uint8_t *s, size_t pos, size_t len, bool documents)
  _requires(pos <= len && len <= s._length && len - pos >= 11)
  _ensures(return == FEMU_SVC_MARKER(pos, documents))
{
  (void)len;
  if (s[pos] != 47U || s[pos + 1U] != 100U || s[pos + 10U] != 47U) return false;
  if (documents)
    return s[pos + 2U] == 111U && s[pos + 3U] == 99U && s[pos + 4U] == 117U && s[pos + 5U] == 109U &&
           s[pos + 6U] == 101U && s[pos + 7U] == 110U && s[pos + 8U] == 116U && s[pos + 9U] == 115U;
  return s[pos + 2U] == 97U && s[pos + 3U] == 116U && s[pos + 4U] == 97U && s[pos + 5U] == 98U &&
         s[pos + 6U] == 97U && s[pos + 7U] == 115U && s[pos + 8U] == 101U && s[pos + 9U] == 115U;
}

/* Zero means absent. A nonzero result is the first position after the marker, even when it ends the name. */
static inline size_t fs_after_first(_array const uint8_t *s, size_t len, size_t from, bool documents)
  _requires(from <= len && len <= s._length)
  _ensures(return <= len)
  _ensures(return != 0 ==> from <= return - 11 && FEMU_SVC_MARKER(return - 11, documents))
  _ensures(_forall(size_t j, (from <= j && j + 11 <= len && (return == 0 || j + 11 < return)) ==>
                              !FEMU_SVC_MARKER(j, documents)))
{
  size_t i = from;
  while (len - i >= 11U)
    _invariant(from <= i && i <= len && len <= s._length)
    _invariant(_forall(size_t j, (from <= j && j < i && j + 11 <= len) ==> !FEMU_SVC_MARKER(j, documents)))
    _decreases(len - i)
  {
    if (femu_svc_marker_at(s, i, len, documents)) return i + 11U;
    i++;
  }
  return 0U;
}

/* The namespace is only stripped if both markers appear in order. A database ID may itself be "documents". */
static inline size_t femu_svc_document_start(_array const uint8_t *s, size_t len, _out size_t *database)
  _requires(len <= s._length)
  _ensures(*database <= len && return <= len)
  _ensures(*database != 0 ==> *database >= 20 && FEMU_SVC_MARKER(*database - 11, false))
  _ensures(return != 0 ==> *database != 0 && return - 11 >= *database && FEMU_SVC_MARKER(return - 11, true))
{
  *database = 0U;
  size_t prefix = femu_svc_projects_prefix(s, len);
  if (prefix == 0U) return 0U;
  size_t db = fs_after_first(s, len, prefix, false);
  *database = db;
  if (db == 0U) return 0U;
  return fs_after_first(s, len, db, true);
}

_include_pulse(SvcPathParts,
  let rec count (s: Seq.seq FStar.UInt8.t) (start i: nat) : Tot nat (decreases i) =
    if i <= start || i > Seq.length s then 1
    else count s start (i - 1) + (if FStar.UInt8.v (Seq.index s (i - 1)) = 47 then 1 else 0)
)
#define FEMU_SVC_SEGMENTS(pos) ((_specint)_inline_pulse(SvcPathParts.count (reveal val_s) (SizeT.v $(start)) (SizeT.v $(pos))))

static inline size_t femu_svc_document_segments(_array const uint8_t *s, size_t start, size_t len)
  _requires(0 < start && start <= len && len <= s._length)
  _ensures((_specint)return == FEMU_SVC_SEGMENTS(len))
  _ensures(1 <= return && return <= len - start + 1)
{
  size_t i = start;
  size_t count = 1U;
  while (i < len)
    _invariant(0 < start && start <= i && i <= len && len <= s._length)
    _invariant(1 <= count && count <= i - start + 1)
    _invariant((_specint)count == FEMU_SVC_SEGMENTS(i))
    _decreases(len - i)
  {
    if (s[i] == 47U) count++;
    i++;
  }
  return count;
}

/* REST requires the first separator after the database to begin the documents marker. */
static inline bool femu_svc_doc_parent(bool rest, size_t start, size_t separator)
  _ensures(return == (start != 0 && (!rest || (_specint)separator + 11 == start)))
{
  return start != 0U && (!rest || (start >= 11U && separator == start - 11U));
}

/* 1 quotes a dot collection, 2 identifies a reserved collection, 3 asks for the generic REST segment diagnostic. */
static inline uint32_t femu_svc_segment_fault(bool collection, bool quotable, bool rest, uint32_t fault)
  _ensures(return == (fault == 0 ? 0 : collection && quotable && fault == 6 ? 1 :
                      collection && fault == 7 ? 2 : rest ? 3 : 4))
{
  if (fault == 0U) return 0U;
  if (collection && quotable && fault == 6U) return 1U;
  if (collection && fault == 7U) return 2U;
  return rest ? 3U : 4U;
}

/* Depth has priority over the byte charge after all components pass their own checks. */
static inline uint32_t femu_svc_name_limit(size_t segments, size_t bytes)
  _ensures(return == (segments / 2 > 100 ? 1 : (_specint)bytes + 17 > 6144 ? 2 : 0))
{
  if (segments / 2U > 100U) return 1U;
  return bytes > 6127U ? 2U : 0U;
}

#endif
