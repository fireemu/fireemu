#ifndef FEMU_CLI_ARTIFACT_IO_H
#define FEMU_CLI_ARTIFACT_IO_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* Reserve a byte to detect growth between stat and read, including for an empty file. */
static inline uint64_t artifact_read_capacity(bool regular, int64_t size, uint64_t limit, uint64_t maximum)
  _ensures((_specint)return == (regular && size >= 0 && (_specint)size <= limit && (_specint)size < maximum ?
                                (_specint)size + 1 : 0))
  _ensures(return <= maximum)
{
  if (!regular || size < 0 || (uint64_t)size > limit || (uint64_t)size >= maximum) return 0;
  return (uint64_t)size + 1;
}

enum { ART_IO_FAILED, ART_IO_RETRY, ART_IO_ZERO, ART_IO_PROGRESS };

/* Retrying EINTR and observing EOF leave the cursor unchanged. Writes reject a zero result. */
static inline uint32_t artifact_transfer(size_t used, size_t limit, int64_t result, bool interrupted, _out size_t *next)
  _ensures(return == (result < 0 && interrupted ? 1 :
                      (result < 0 || (_specint)used + (_specint)result > limit ? 0 : (result == 0 ? 2 : 3))))
  _ensures((_specint)*next == (return == 3 ? (_specint)used + (_specint)result : (_specint)used))
  _ensures(return == 3 ==> used < *next && *next <= limit)
{
  *next = used;
  if (result < 0) return interrupted ? ART_IO_RETRY : ART_IO_FAILED;
  if (used > limit) return ART_IO_FAILED;
  uint64_t room = (uint64_t)(limit - used);
  if ((uint64_t)result > room) return ART_IO_FAILED;
  if (result == 0) return ART_IO_ZERO;
  *next = used + (size_t)result;
  return ART_IO_PROGRESS;
}

/* A close failure matters only when the data and fsync succeeded. Preserve the earlier error otherwise. */
static inline bool artifact_finish_write(bool complete, int32_t saved, bool closed, int32_t close_error,
                                         int32_t fallback, _out int32_t *failure)
  _ensures(return == (complete && closed))
  _ensures(*failure == (complete ? (closed ? 0 : close_error) : (saved == 0 ? fallback : saved)))
{
  if (!complete) {
    *failure = saved == 0 ? fallback : saved;
    return false;
  }
  *failure = closed ? 0 : close_error;
  return closed;
}

enum { ART_FILE_REJECT, ART_FILE_ABSENT, ART_FILE_READ };

static inline uint32_t artifact_optional_file(bool found, bool missing, bool regular)
  _ensures(return == (found ? (regular ? 2 : 0) : (missing ? 1 : 0)))
{
  if (!found) return missing ? ART_FILE_ABSENT : ART_FILE_REJECT;
  return regular ? ART_FILE_READ : ART_FILE_REJECT;
}

/* The Auth-only reader accepts exactly two members at each level, with a string version at the root. */
static inline bool artifact_manifest_shape(size_t root_count, bool version, bool auth_object, size_t auth_count)
  _ensures(return == (root_count == 2 && version && auth_object && auth_count == 2))
{
  return root_count == 2 && version && auth_object && auth_count == 2;
}

/* Missing flags preserve an inherited setting. Reject a malformed flag without changing the destination. */
static inline bool artifact_update_flag(bool found, bool boolean, bool value, bool *present, bool *enabled)
  _ensures(return == (!found || boolean))
  _ensures(*present == ((found && boolean) || _old(*present)))
  _ensures(*enabled == (found && boolean ? value : _old(*enabled)))
{
  if (!found) return true;
  if (!boolean) return false;
  *present = true;
  *enabled = value;
  return true;
}

static inline bool artifact_copyable(bool regular, uint64_t links, int64_t size, uint64_t remaining)
  _ensures(return == (regular && links == 1 && size >= 0 && (_specint)size <= remaining))
{
  if (!regular || links != 1 || size < 0) return false;
  return (uint64_t)size <= remaining;
}

/* A grown file can exceed the bound established by fstat. Check every chunk before charging it. */
static inline bool artifact_charge(uint64_t bytes, uint64_t *remaining, uint64_t *copied)
  _ensures(return == (bytes <= _old(*remaining) && (_specint)_old(*copied) + (_specint)bytes <= 18446744073709551615))
  _ensures((_specint)*remaining == (_specint)_old(*remaining) - (return ? (_specint)bytes : 0))
  _ensures((_specint)*copied == (_specint)_old(*copied) + (return ? (_specint)bytes : 0))
{
  if (bytes > *remaining || bytes > UINT64_MAX - *copied) return false;
  *remaining -= bytes;
  *copied += bytes;
  return true;
}

/* Directory and JSON names are case sensitive. A named Firestore directory also permits a suffix. */
static inline bool artifact_name_matches(_array const uint8_t *name, size_t len,
                                         _array const uint8_t *literal, size_t width, bool whole)
  _requires(len <= name._length && width <= literal._length)
  _ensures(return == (width <= len && (!whole || len == width) && _forall(size_t k, k < width ==> name[k] == literal[k])))
{
  if (width > len || (whole && width != len)) return false;
  size_t i = 0;
  while (i < width)
    _invariant(i <= width && width <= len && len <= name._length && width <= literal._length)
    _invariant(_forall(size_t k, k < i ==> name[k] == literal[k]))
    _decreases(width - i)
  {
    if (name[i] != literal[i]) return false;
    ++i;
  }
  return true;
}

#endif
