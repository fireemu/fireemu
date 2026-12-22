#ifndef FEMU_CLI_SUITE_POLICY_H
#define FEMU_CLI_SUITE_POLICY_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* Both the file name splitter and the directory walker need a nonempty path without embedded NULs. */
static inline bool suite_path_bytes(_array const uint8_t *path, size_t len, size_t limit)
  _requires(len <= path._length)
  _ensures(return == (len > 0 && len <= limit && _forall(size_t k, k < len ==> path[k] != 0)))
{
  if (!len || len > limit) return false;
  size_t i = 0;
  while (i < len)
    _invariant(i <= len && len <= path._length)
    _invariant(_forall(size_t k, k < i ==> path[k] != 0))
    _decreases(len - i)
  {
    if (path[i] == 0) return false;
    ++i;
  }
  return true;
}

/* A slash at position zero would make the parent empty. The limit excludes the final NUL. */
static inline bool suite_leaf_fits(size_t len, size_t start, size_t limit)
  _ensures(return == (start <= len && start != 1 && len - start <= limit))
{
  return start != 1 && start <= len && len - start <= limit;
}

/* A manifest path may contain "." or repeated separators. Only an entire ".." component is forbidden. */
#define FEMU_SUITE_PARENT(p, len, i) \
  (i + 2 <= (len) && ((i) == 0 || (p)[i - 1] == 47) && (p)[i] == 46 && (p)[i + 1] == 46 && \
   (i + 2 == (len) || (p)[i + 2] == 47))

static inline bool suite_parent_at(_array const uint8_t *path, size_t len, size_t at)
  _requires(at <= len && len <= path._length)
  _ensures(return == FEMU_SUITE_PARENT(path, len, at))
{
  if (len - at < 2) return false;
  if (at != 0 && path[at - 1] != '/') return false;
  if (path[at] != '.' || path[at + 1] != '.') return false;
  return len - at == 2 || path[at + 2] == '/';
}

static inline bool suite_relative(_array const uint8_t *path, size_t len)
  _requires(len <= path._length)
  _ensures(return == (len > 0 && path[0] != 47 &&
                      _forall(size_t k, k < len ==> path[k] != 0 && !FEMU_SUITE_PARENT(path, len, k))))
{
  if (len == 0 || path[0] == '/') return false;
  size_t i = 0;
  while (i < len)
    _invariant(i <= len && len <= path._length)
    _invariant(_forall(size_t k, k < i ==> path[k] != 0 && !FEMU_SUITE_PARENT(path, len, k)))
    _decreases(len - i)
  {
    if (path[i] == 0) return false;
    if (suite_parent_at(path, len, i)) return false;
    ++i;
  }
  return true;
}

#undef FEMU_SUITE_PARENT

/* Only version 2 carries an expiration offset. The admin endpoint parses the duration itself. */
#define FEMU_SUITE_DURATION_BYTE(c) (((c) >= 48 && (c) <= 57) || (c) == 46 || (c) == 115)

static inline bool suite_ttl_offset(_array const uint8_t *text, size_t len, int64_t version)
  _requires(len <= text._length)
  _ensures(return == (version == 2 && len > 0 && len <= 15 &&
                      _forall(size_t k, k < len ==> FEMU_SUITE_DURATION_BYTE(text[k]))))
{
  if (version != 2 || len == 0 || len > 15) return false;
  size_t i = 0;
  while (i < len)
    _invariant(i <= len && len <= text._length)
    _invariant(_forall(size_t k, k < i ==> FEMU_SUITE_DURATION_BYTE(text[k])))
    _decreases(len - i)
  {
    uint8_t c = text[i];
    if ((c < '0' || c > '9') && c != '.' && c != 's') return false;
    ++i;
  }
  return true;
}

#undef FEMU_SUITE_DURATION_BYTE

static inline bool suite_object_fits(int64_t bytes, uint64_t object_limit, uint64_t remaining)
  _ensures(return == (bytes >= 0 && bytes <= object_limit && bytes <= remaining))
{
  if (bytes < 0) return false;
  return (uint64_t)bytes <= object_limit && (uint64_t)bytes <= remaining;
}

/* A short file is a failed restore. Charge only exact reads against the outer budget. */
static inline bool suite_charge_blob(size_t budget, size_t declared, size_t read_bytes, _out size_t *left)
  _ensures(return == (declared == read_bytes && read_bytes <= budget))
  _ensures(*left == (return ? budget - read_bytes : budget))
{
  *left = budget;
  if (declared != read_bytes || read_bytes > budget) return false;
  *left = budget - read_bytes;
  return true;
}

/* Reject overflow before changing any of the partition counters. */
static inline bool suite_add_totals(uint64_t *documents, uint64_t *payload, uint64_t *framed,
                                    uint64_t count, uint64_t bytes, uint64_t frame_bytes)
  _ensures(return == ((_specint)_old(*documents) + (_specint)count <= 18446744073709551615 &&
                      (_specint)_old(*payload) + (_specint)bytes <= 18446744073709551615 &&
                      (_specint)_old(*framed) + (_specint)frame_bytes <= 18446744073709551615))
  _ensures((_specint)*documents == (_specint)_old(*documents) + (return ? (_specint)count : 0))
  _ensures((_specint)*payload == (_specint)_old(*payload) + (return ? (_specint)bytes : 0))
  _ensures((_specint)*framed == (_specint)_old(*framed) + (return ? (_specint)frame_bytes : 0))
{
  if (count > UINT64_MAX - *documents || bytes > UINT64_MAX - *payload || frame_bytes > UINT64_MAX - *framed)
    return false;
  *documents += count;
  *payload += bytes;
  *framed += frame_bytes;
  return true;
}

/* Managed exports count entity bytes. Suite exports from Rust include LevelDB framing. */
static inline bool suite_partition_matches(uint64_t documents, uint64_t payload, uint64_t framed,
                                           uint64_t expected_documents, uint64_t expected_bytes)
  _ensures(return == (documents == expected_documents && (payload == expected_bytes || framed == expected_bytes)))
{
  return documents == expected_documents && (payload == expected_bytes || framed == expected_bytes);
}

/* The top-level manifest accepts an optional fireemu object, but no Data Connect export. */
static inline bool suite_manifest_shape(bool version_string, bool dataconnect, bool extension, bool object)
  _ensures(return == (version_string && !dataconnect && (!extension || object)))
{
  return version_string && !dataconnect && (!extension || object);
}

/* The literal part of the TTL request occupies 50 bytes. Reserve the terminator before narrowing any precision to int. */
static inline bool suite_field_path_fits(size_t project, size_t db, size_t group, size_t field, size_t capacity)
  _ensures(return == (50 + project + db + group + field < capacity))
  _ensures(return ==> project < capacity && db < capacity && group < capacity && field < capacity)
{
  if (capacity <= 50) return false;
  size_t left = capacity - 50;
  if (project >= left) return false;
  left -= project;
  if (db >= left) return false;
  left -= db;
  if (group >= left) return false;
  return field < left - group;
}

static inline bool suite_fields_supported(bool array, bool integer_version, int64_t version)
  _ensures(return == (array && integer_version && (version == 1 || version == 2)))
{
  return array && integer_version && (version == 1 || version == 2);
}

/* Use the same optional-array rule at preflight and at restore. */
static inline bool suite_named_count(bool present, bool array, size_t count, _out size_t *length)
  _ensures(return == (!present || array))
  _ensures(*length == (present && array ? count : 0))
{
  *length = 0;
  if (!present) return true;
  if (!array) return false;
  *length = count;
  return true;
}

/* A missing source is admissible only when the exit export has the same pending path. The caller also checks the parent identity. */
static inline bool suite_first_run(bool missing, bool pinned, bool present, bool same_name, bool same_parents)
  _ensures(return == (missing && pinned && !present && same_name && same_parents))
{
  return missing && pinned && !present && same_name && same_parents;
}

/* -1 rejects the metadata. The optional access flag defaults to false. */
static inline int32_t suite_bucket_mode(size_t name_len, bool invalid_name, bool present, bool boolean, bool enabled)
  _ensures(return == (name_len == 0 || invalid_name || (present && !boolean) ? -1 : (present && enabled ? 1 : 0)))
{
  if (!name_len || invalid_name || (present && !boolean)) return -1;
  return present && enabled ? 1 : 0;
}

/* 0 skips unrelated files, 1 restores the stem, 2 rejects an empty stem, 3 rejects an object over the import's count
 * limit (FEMU_IMPORT_MAX_OBJECTS). */
#define FEMU_SUITE_JSON_FILE(name, n) \
  ((n) >= 5 && (name)[n - 5] == 46 && (name)[n - 4] == 106 && (name)[n - 3] == 115 && \
   (name)[n - 2] == 111 && (name)[n - 1] == 110)

static inline uint32_t suite_file_action(_array const uint8_t *name, size_t len, bool storage, size_t count)
  _requires(len <= name._length)
  _ensures(return == (!FEMU_SUITE_JSON_FILE(name, len) ? 0 : (len == 5 ? 2 : (storage && count >= 1000000 ? 3 : 1))))
  _ensures(return == 1 ==> len > 5 && (!storage || count < 1000000))
{
  if (len < 5 || name[len - 5] != '.' || name[len - 4] != 'j' || name[len - 3] != 's' ||
      name[len - 2] != 'o' || name[len - 1] != 'n') return 0;
  if (len == 5) return 2;
  return storage && count >= 1000000 ? 3 : 1;
}

#undef FEMU_SUITE_JSON_FILE

/* 1 succeeds, 2 asks for a database diagnostic, 0 is any other failure. */
static inline uint32_t suite_reply(uint32_t status, bool database)
  _ensures(return == (status == 200 || (database && status == 204) ? 1 : (database && status == 400 ? 2 : 0)))
{
  if (status == 200 || (database && status == 204)) return 1;
  return database && status == 400 ? 2 : 0;
}

enum { ART_AUTH = 1, ART_FIRESTORE = 2, ART_STORAGE = 4, ART_DATABASE = 8 };

/* Auth is loaded at preflight. The remaining services restore in Firestore, Storage, Database order. */
static inline uint32_t suite_selected_product(uint32_t selected, size_t index)
  _ensures(return == (index == 0 ? (selected & 2) : (index == 1 ? (selected & 4) : (index == 2 ? (selected & 8) : 0))))
{
  if (index == 0) return selected & ART_FIRESTORE;
  if (index == 1) return selected & ART_STORAGE;
  if (index == 2) return selected & ART_DATABASE;
  return 0;
}
#endif
