#ifndef FEMU_FS_IDS_H
#define FEMU_FS_IDS_H
/* Firestore ids and names as the reference spells them (`ids.rs`, `query_messages.rs`): project and database ids,
 * collection ids, the reserved `__x__` pattern and simple field-path segments. Pure decisions over bytes, proved. */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* `[a-z0-9-]` */
#define FEMU_FS_LOWER_ID_BYTE(c) (((c) >= 97 && (c) <= 122) || ((c) >= 48 && (c) <= 57) || (c) == 45)
/* `[A-Za-z_]` */
#define FEMU_FS_IDENT_START(c) (((c) >= 65 && (c) <= 90) || ((c) >= 97 && (c) <= 122) || (c) == 95)
/* `[A-Za-z0-9_]` */
#define FEMU_FS_IDENT_BYTE(c) (FEMU_FS_IDENT_START(c) || ((c) >= 48 && (c) <= 57))
/* The URL-safe and standard base64 alphabets with padding. */
#define FEMU_FS_BASE64_BYTE(c) \
  (((c) >= 65 && (c) <= 90) || ((c) >= 97 && (c) <= 122) || ((c) >= 48 && (c) <= 57) || (c) == 43 || (c) == 47 || \
   (c) == 61 || (c) == 45 || (c) == 95)

/* `(default)` */
#define FEMU_FS_DEFAULT_DB(s, n) \
  ((n) == 9 && (s)[0] == 40 && (s)[1] == 100 && (s)[2] == 101 && (s)[3] == 102 && (s)[4] == 97 && (s)[5] == 117 && \
   (s)[6] == 108 && (s)[7] == 116 && (s)[8] == 41)
/* `.` or `..` */
#define FEMU_FS_DOT_NAME(s, n) (((n) == 1 && (s)[0] == 46) || ((n) == 2 && (s)[0] == 46 && (s)[1] == 46))
/* `__x__` */
#define FEMU_FS_RESERVED(s, n) ((n) >= 4 && (s)[0] == 95 && (s)[1] == 95 && (s)[n - 2] == 95 && (s)[n - 1] == 95)

/* `__x__`: four bytes or more that start and end with two underscores. */
static inline bool femu_fs_reserved_name(_array const uint8_t *s, size_t n)
  _requires(n <= s._length)
  _ensures(return == (n >= 4 && s[0] == 95 && s[1] == 95 && s[n - 2] == 95 && s[n - 1] == 95))
{
  return n >= 4U && s[0] == 95U && s[1] == 95U && s[n - 2U] == 95U && s[n - 1U] == 95U;
}

/* `.` or `..` */
static inline bool femu_fs_dot_name(_array const uint8_t *s, size_t n)
  _requires(n <= s._length)
  _ensures(return == ((n == 1 && s[0] == 46) || (n == 2 && s[0] == 46 && s[1] == 46)))
{
  if (n == 1U) return s[0] == 46U;
  return n == 2U && s[0] == 46U && s[1] == 46U;
}

/* Whether every byte of `s[0..n)` is in `[a-z0-9-]`. */
static inline bool femu_fs_lower_id_bytes(_array const uint8_t *s, size_t n)
  _requires(n <= s._length)
  _ensures(return ==> _forall(size_t j, j < n ==> FEMU_FS_LOWER_ID_BYTE(s[j])))
  _ensures(_forall(size_t j, j < n ==> FEMU_FS_LOWER_ID_BYTE(s[j])) ==> return)
{
  size_t i = 0U;
  while (i < n)
    _invariant(i <= n && n <= s._length)
    _invariant(_forall(size_t j, j < i ==> FEMU_FS_LOWER_ID_BYTE(s[j])))
    _decreases(n - i)
  {
    uint8_t c = s[i];
    if (!FEMU_FS_LOWER_ID_BYTE(c)) return false;
    i++;
  }
  return true;
}

/* A project id, or a database id other than `(default)`: 1..63 of `[a-z0-9-]`, no hyphen at either end. */
static inline bool femu_fs_lowercase_id(_array const uint8_t *s, size_t n)
  _requires(n <= s._length)
  _ensures(return ==> (n >= 1 && n <= 63 && s[0] != 45 && s[n - 1] != 45))
  _ensures(return ==> _forall(size_t j, j < n ==> FEMU_FS_LOWER_ID_BYTE(s[j])))
  _ensures((n >= 1 && n <= 63 && s[0] != 45 && s[n - 1] != 45 && _forall(size_t j, j < n ==> FEMU_FS_LOWER_ID_BYTE(s[j]))) ==> return)
{
  if (n == 0U || n > 63U) return false;
  if (s[0] == 45U || s[n - 1U] == 45U) return false;
  return femu_fs_lower_id_bytes(s, n);
}

/* `(default)` */
static inline bool femu_fs_default_database(_array const uint8_t *s, size_t n)
  _requires(n <= s._length)
  _ensures(return == (n == 9 && s[0] == 40 && s[1] == 100 && s[2] == 101 && s[3] == 102 && s[4] == 97 && s[5] == 117 &&
                      s[6] == 108 && s[7] == 116 && s[8] == 41))
{
  return n == 9U && s[0] == 40U && s[1] == 100U && s[2] == 101U && s[3] == 102U && s[4] == 97U && s[5] == 117U &&
         s[6] == 108U && s[7] == 116U && s[8] == 41U;
}

/* `DatabaseId`: `(default)`, or a lowercase id. */
static inline bool femu_fs_database_id(_array const uint8_t *s, size_t n)
  _requires(n <= s._length)
  _ensures(return ==> (FEMU_FS_DEFAULT_DB(s, n) || (n >= 1 && n <= 63 && s[0] != 45 && s[n - 1] != 45)))
  _ensures(return ==> (FEMU_FS_DEFAULT_DB(s, n) || _forall(size_t j, j < n ==> FEMU_FS_LOWER_ID_BYTE(s[j]))))
  _ensures(FEMU_FS_DEFAULT_DB(s, n) ==> return)
  _ensures((n >= 1 && n <= 63 && s[0] != 45 && s[n - 1] != 45 && _forall(size_t j, j < n ==> FEMU_FS_LOWER_ID_BYTE(s[j]))) ==> return)
{
  return FEMU_FS_DEFAULT_DB(s, n) || femu_fs_lowercase_id(s, n);
}

/* UUID shape is independent of the general database name grammar. */
#define FEMU_FS_UUID_BYTE(i,c) (((i) == 8 || (i) == 13 || (i) == 18 || (i) == 23) ? (c) == 45 : (((c) >= 48 && (c) <= 57) || ((c) >= 97 && (c) <= 102)))
static inline bool femu_fs_uuid_id(_array const uint8_t *s, size_t n)
  _requires(n <= s._length)
  _ensures(return == (n == 36 && _forall(size_t j, j < n ==> FEMU_FS_UUID_BYTE(j,s[j]))))
{
  if (n != 36U) return false;
  size_t i = 0U;
  while (i < n)
    _invariant(i <= n && n == 36 && n <= s._length)
    _invariant(_forall(size_t j, j < i ==> FEMU_FS_UUID_BYTE(j,s[j])))
    _decreases(n - i)
  {
    uint8_t c = s[i];
    if (!FEMU_FS_UUID_BYTE(i,c)) return false;
    i++;
  }
  return true;
}

static inline int femu_fs_alias_error(_array const uint8_t *s, size_t n)
  _requires(n <= s._length)
  _ensures(return == (n > 1500 ? 1 : FEMU_FS_RESERVED(s,n) ? 2 : 0))
{
  if (n > 1500U) return 1;
  return femu_fs_reserved_name(s, n) ? 2 : 0;
}

/* A database id that a request may create: `(default)`, or 4..63 of `[a-z0-9-]` that start with a letter and do not end
 * with a hyphen and exclude UUIDs. */
static inline bool femu_fs_creatable_database_id(_array const uint8_t *s, size_t n)
  _requires(n <= s._length)
  _ensures(return ==> (FEMU_FS_DEFAULT_DB(s, n) || (n >= 4 && n <= 63 && s[0] >= 97 && s[0] <= 122 && s[n - 1] != 45)))
  _ensures(return ==> (FEMU_FS_DEFAULT_DB(s, n) || _forall(size_t j, j < n ==> FEMU_FS_LOWER_ID_BYTE(s[j]))))
  _ensures(FEMU_FS_DEFAULT_DB(s, n) ==> return)
  _ensures(return ==> !(n == 36 && _forall(size_t j, j < n ==> FEMU_FS_UUID_BYTE(j,s[j]))))
  _ensures((!(n == 36 && _forall(size_t j, j < n ==> FEMU_FS_UUID_BYTE(j,s[j]))) && n >= 4 && n <= 63 && s[0] >= 97 && s[0] <= 122 && s[n - 1] != 45 && _forall(size_t j, j < n ==> FEMU_FS_LOWER_ID_BYTE(s[j]))) ==> return)
{
  if (femu_fs_default_database(s, n)) return true;
  if (n < 4U || n > 63U) return false;
  if (s[0] < 97U || s[0] > 122U || s[n - 1U] == 45U) return false;
  return !femu_fs_uuid_id(s, n) && femu_fs_lower_id_bytes(s, n);
}

/* The first `/` in `s[0..n)`, or `n`. */
static inline size_t femu_fs_slash_at(_array const uint8_t *s, size_t n)
  _requires(n <= s._length)
  _ensures(return <= n)
  _ensures(return < n ==> s[return] == 47)
  _ensures(_forall(size_t j, j < return ==> s[j] != 47))
{
  size_t i = 0U;
  while (i < n)
    _invariant(i <= n && n <= s._length)
    _invariant(_forall(size_t j, j < i ==> s[j] != 47))
    _decreases(n - i)
  {
    if (s[i] == 47U) return i;
    i++;
  }
  return n;
}

/* Production's refusal of a query kind (`query_messages.rs` `collection_id_error`), in its order: 0 none, 1 longer than
 * 1500 bytes, 2 holds `/`, 3 reserved (`.`, `..` or `__x__`). */
static inline uint32_t femu_fs_collection_refusal(_array const uint8_t *s, size_t n)
  _requires(n <= s._length)
  _ensures(return <= 3)
  _ensures((return == 1) == (n > 1500))
  _ensures(return == 2 ==> !_forall(size_t j, j < n ==> s[j] != 47))
  _ensures((n <= 1500 && !_forall(size_t j, j < n ==> s[j] != 47)) ==> return == 2)
  _ensures((return == 3) == (n <= 1500 && _forall(size_t j, j < n ==> s[j] != 47) &&
                             (FEMU_FS_DOT_NAME(s, n) || FEMU_FS_RESERVED(s, n))))
{
  if (n > 1500U) return 1U;
  size_t slash = femu_fs_slash_at(s, n);
  if (slash < n) return 2U;
  if (femu_fs_dot_name(s, n) || femu_fs_reserved_name(s, n)) return 3U;
  return 0U;
}

/* A collection group id in an index or field configuration (`ids.rs` `CollectionId`): 1..1500 bytes of UTF-8 (`utf8` is
 * the caller's check of the whole id), no `/`, not `.`, `..` or `__x__`. */
static inline bool femu_fs_collection_group_id(_array const uint8_t *s, size_t n, bool utf8)
  _requires(n <= s._length)
  _ensures(return == (utf8 && n >= 1 && n <= 1500 && _forall(size_t j, j < n ==> s[j] != 47) &&
                      !FEMU_FS_DOT_NAME(s, n) && !FEMU_FS_RESERVED(s, n)))
{
  return n != 0U && femu_fs_collection_refusal(s, n) == 0U && utf8;
}

/* An unquoted field-path segment: `[A-Za-z_][A-Za-z0-9_]*`. */
static inline bool femu_fs_simple_ident(_array const uint8_t *s, size_t n)
  _requires(n <= s._length)
  _ensures(return ==> (n >= 1 && FEMU_FS_IDENT_START(s[0])))
  _ensures(return ==> _forall(size_t j, j < n ==> FEMU_FS_IDENT_BYTE(s[j])))
  _ensures((n >= 1 && FEMU_FS_IDENT_START(s[0]) && _forall(size_t j, j < n ==> FEMU_FS_IDENT_BYTE(s[j]))) ==> return)
{
  if (n == 0U) return false;
  uint8_t c0 = s[0];
  if (!FEMU_FS_IDENT_START(c0)) return false;
  size_t i = 1U;
  while (i < n)
    _invariant(1 <= i && i <= n && n <= s._length)
    _invariant(_forall(size_t j, j < i ==> FEMU_FS_IDENT_BYTE(s[j])))
    _decreases(n - i)
  {
    uint8_t c = s[i];
    if (!FEMU_FS_IDENT_BYTE(c)) return false;
    i++;
  }
  return true;
}

/* An etag as the admin API writes it: a positive multiple of four bytes of base64 text. */
static inline bool femu_fs_base64_text(_array const uint8_t *s, size_t n)
  _requires(n <= s._length)
  _ensures(return ==> (n > 0 && n % 4 == 0))
  _ensures(return ==> _forall(size_t j, j < n ==> FEMU_FS_BASE64_BYTE(s[j])))
  _ensures((n > 0 && n % 4 == 0 && _forall(size_t j, j < n ==> FEMU_FS_BASE64_BYTE(s[j]))) ==> return)
{
  if (n == 0U || n % 4U != 0U) return false;
  size_t i = 0U;
  while (i < n)
    _invariant(i <= n && n <= s._length)
    _invariant(_forall(size_t j, j < i ==> FEMU_FS_BASE64_BYTE(s[j])))
    _decreases(n - i)
  {
    uint8_t c = s[i];
    if (!FEMU_FS_BASE64_BYTE(c)) return false;
    i++;
  }
  return true;
}

#endif
