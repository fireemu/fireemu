#ifndef FEMU_RTDB_STREAM_SCAN_H
#define FEMU_RTDB_STREAM_SCAN_H

/* The `path` of a stream event, as a kernel over the two paths. */

#include <stddef.h>
#include <stdint.h>

#include "pal.h"
#include "femu_rtdb_path.h"

/* The path an event at `path` reports to a stream at `location`, which contains it: `/` for the stream's own
 * location, else the part of `path` below it with its opening slash (`/b/c` of `a/b/c` for `a`). Written to `text`
 * (FEMU_RTDB_PATH_CAP_BYTES + 2 bytes, not NUL-terminated); its length. */
static inline size_t femu_rtdb_stream_event_path(const femu_rtdb_path_t *location, const femu_rtdb_path_t *path,
                                                 _array char *text)
  _requires(text._length == 1539 && location->len <= path->len && path->len <= 1537)
  _requires(location->len == 0 || location->len == path->len || path->text[location->len] == 47)
  _ensures(text._length == 1539 && text[0] == 47)
  _ensures(location->len == path->len ==> return == 1)
  _ensures((location->len < path->len && location->len == 0) ==>
           ((_specint)return == (_specint)path->len + 1 &&
            _forall(_specint k, (k >= 1 && k <= (_specint)path->len) ==> text[k] == (char)path->text[k - 1])))
  _ensures((location->len < path->len && location->len > 0) ==>
           ((_specint)return == (_specint)path->len - (_specint)location->len &&
            _forall(_specint k, (k >= 0 && k < (_specint)return) ==> text[k] == (char)path->text[(_specint)location->len + k])))
{
  text[0] = '/';
  if (location->len == path->len) return 1U;
  size_t from = location->len == 0U ? 0U : (size_t)location->len + 1U;
  size_t count = (size_t)path->len - from;
  for (size_t i = 0U; i < count; i++)
    _invariant(i <= count && count == path->len - from && from <= path->len && path->len <= 1537)
    _invariant(from == (location->len == 0 ? 0 : location->len + 1) && location->len < path->len)
    _invariant(text._length == 1539 && text[0] == 47)
    _invariant(_forall(_specint k, (k >= 1 && k <= (_specint)i) ==> text[k] == (char)path->text[(_specint)from + k - 1]))
  {
    text[i + 1U] = (char)path->text[from + i];
  }
  return count + 1U;
}

#endif
