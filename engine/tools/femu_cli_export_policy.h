#ifndef FEMU_CLI_EXPORT_POLICY_H
#define FEMU_CLI_EXPORT_POLICY_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"
#include "femu_cli_suite_policy.h"

/* Both writers require a single path component. Directory names must also be nonempty. */
static inline bool hub_entry_name(_array const uint8_t *name, size_t len, bool directory)
  _requires(len <= name._length)
  _ensures(return == ((!directory || len != 0) && _forall(size_t k, k < len ==> name[k] != 47)))
{
  if (directory && !len) return false;
  size_t i = 0;
  while (i < len)
    _invariant(i <= len && len <= name._length)
    _invariant(_forall(size_t k, k < i ==> name[k] != 47))
    _decreases(len - i)
  {
    if (name[i] == '/') return false;
    ++i;
  }
  return true;
}

enum { HUB_SKIP_SIDECAR, HUB_WRITE_SIDECAR, HUB_SIDECAR_TOO_LARGE };

static inline uint32_t hub_auth_sidecar(size_t len, size_t limit)
  _ensures(return == (len == 0 ? 0 : (len <= limit ? 1 : 2)))
{
  if (len > limit) return HUB_SIDECAR_TOO_LARGE;
  return len ? HUB_WRITE_SIDECAR : HUB_SKIP_SIDECAR;
}

/* Replace projects/ with dev~ in the app ID. Each separator must leave a nonempty suffix. */
static inline size_t hub_database_start(size_t len, size_t slash, _out size_t *app_len)
  _ensures(return == (slash >= 9 && (_specint)slash + 11 < len ? slash + 11 : len))
  _ensures(*app_len == (return < len ? slash - 9 + 4 : 0))
  _ensures(return < len ==> 4 <= *app_len && *app_len <= len && slash + 11 == return)
{
  *app_len = 0;
  if (slash < 9 || slash >= len || len - slash <= 11) return len;
  *app_len = slash - 9 + 4;
  return slash + 11;
}

static inline size_t hub_document_start(size_t len, size_t db, size_t slash, size_t count, size_t capacity)
  _ensures(return == (db < slash && (_specint)slash + 11 < len && count < capacity ? slash + 11 : len))
  _ensures(return < len ==> db < slash && count < capacity && slash + 11 == return)
{
  if (slash <= db || slash >= len || len - slash <= 11 || count >= capacity) return len;
  return slash + 11;
}

/* Skip continuation bytes. Every other byte needs one slot, with an underscore for unsupported characters. */
#define FEMU_HUB_LITERAL(c) (((c) >= 97 && (c) <= 122) || ((c) >= 65 && (c) <= 90) || ((c) >= 48 && (c) <= 57) || (c) == 45)

static inline int32_t hub_named_step(uint8_t c, size_t used, size_t limit)
  _ensures(return == (128 <= c && c < 192 ? 0 : (used >= limit ? -1 : (FEMU_HUB_LITERAL(c) ? (_specint)c : 95))))
  _ensures(return > 0 ==> used < limit && return <= 122)
{
  if (c >= 128 && c < 192) return 0;
  if (used >= limit) return -1;
  if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-') return c;
  return '_';
}

#undef FEMU_HUB_LITERAL

static inline bool hub_section_shape(size_t files, uint64_t documents, uint64_t expected)
  _ensures(return == (files == 3 && documents == expected))
{
  return files == 3 && documents == expected;
}

/* Both lists include the default entry. Zero indicates that the extra slot or the sum would overflow. */
static inline size_t hub_name_slots(size_t configured, size_t records, size_t limit)
  _ensures((_specint)return == ((_specint)configured + (_specint)records + 1 <= limit ?
                                (_specint)configured + (_specint)records + 1 : 0))
  _ensures(return != 0 ==> return > configured && return > records && return <= limit)
{
  if (configured >= limit || records >= limit - configured) return 0;
  return configured + records + 1;
}

static inline bool hub_null_namespace(_array const uint8_t *json, size_t len)
  _requires(len <= json._length)
  _ensures(return == (len == 4 && json[0] == 110 && json[1] == 117 && json[2] == 108 && json[3] == 108))
{
  return len == 4 && json[0] == 'n' && json[1] == 'u' && json[2] == 'l' && json[3] == 'l';
}

/* Version 2 is sticky once any field carries an expiration offset. */
static inline int32_t hub_ttl_version(int32_t previous, bool offset)
  _ensures(return == (previous == 2 || offset ? 2 : 1))
{
  return previous == 2 || offset ? 2 : 1;
}

/* The object key is obj/<bucket>/<name>. Keep the original empty-component behavior. */
static inline bool hub_object_parts(size_t len, size_t slash, _out size_t *bucket, _out size_t *name)
  _ensures(return == (slash >= 4 && slash < len))
  _ensures(*bucket == (return ? slash - 4 : 0))
  _ensures(*name == (return ? len - slash - 1 : 0))
  _ensures(return ==> (_specint)*bucket + (_specint)*name + 5 == len)
{
  *bucket = 0;
  *name = 0;
  if (slash < 4 || slash >= len) return false;
  *bucket = slash - 4;
  *name = len - slash - 1;
  return true;
}

enum { HUB_NUMBER_INVALID, HUB_NUMBER_VALID, HUB_SIZE_MISMATCH };

/* The third numeric field is the payload length. All three must fit a JSON signed integer. */
static inline uint32_t hub_object_number(size_t index, uint64_t value, uint64_t bytes)
  _ensures(return == (index > 2 || value > 9223372036854775807 ? 0 : (index == 2 && value != bytes ? 2 : 1)))
{
  if (index > 2 || value > INT64_MAX) return HUB_NUMBER_INVALID;
  return index == 2 && value != bytes ? HUB_SIZE_MISMATCH : HUB_NUMBER_VALID;
}

enum { HUB_ENTRY_OTHER, HUB_ENTRY_VERSION, HUB_ENTRY_BUCKET, HUB_ENTRY_OBJECT };

static inline uint32_t hub_entry_kind(_array const uint8_t *key, size_t len)
  _requires(len <= key._length)
  _ensures(return == (len <= 4 || key[3] != 47 ? 0 :
                      (key[0] == 118 && key[1] == 101 && key[2] == 114 ? 1 :
                      (key[0] == 98 && key[1] == 107 && key[2] == 116 ? 2 :
                      (key[0] == 111 && key[1] == 98 && key[2] == 106 ? 3 : 0)))))
{
  if (len <= 4 || key[3] != '/') return HUB_ENTRY_OTHER;
  if (key[0] == 'v' && key[1] == 'e' && key[2] == 'r') return HUB_ENTRY_VERSION;
  if (key[0] == 'b' && key[1] == 'k' && key[2] == 't') return HUB_ENTRY_BUCKET;
  if (key[0] == 'o' && key[1] == 'b' && key[2] == 'j') return HUB_ENTRY_OBJECT;
  return HUB_ENTRY_OTHER;
}

/* Count omissions separately from deciding whether a bucket has saved configuration. */
static inline bool hub_bucket_action(int32_t versioning, size_t labels, uint64_t metageneration, int32_t uniform,
                                     size_t created_len,
                                     _out bool *versioned, _out bool *labeled)
  _ensures(return == (uniform >= 0 || created_len > 0))
  _ensures(*versioned == (versioning >= 0))
  _ensures(*labeled == (labels != 0 || metageneration > 1))
{
  *versioned = versioning >= 0;
  *labeled = labels != 0 || metageneration > 1;
  return uniform >= 0 || created_len > 0;
}

/* Publication and manifest rendering must agree on the four managed sections. */
static inline uint32_t hub_sections(bool auth_disabled, bool firestore, bool storage_disabled, bool database)
  _ensures(return == ((auth_disabled ? 0 : 1) + (firestore ? 2 : 0) + (storage_disabled ? 0 : 4) + (database ? 8 : 0)))
  _ensures(return <= 15)
{
  uint32_t selected = auth_disabled ? 0U : ART_AUTH;
  selected += firestore ? ART_FIRESTORE : 0U;
  selected += storage_disabled ? 0U : ART_STORAGE;
  return selected + (database ? ART_DATABASE : 0U);
}

enum { HUB_PREPARE_FAILED, HUB_TARGET_LINK, HUB_TARGET_FILE, HUB_TARGET_UNTRUSTED, HUB_TARGET_OCCUPIED };

static inline uint32_t hub_export_error(bool present, bool link, bool not_directory, bool denied, bool conflict)
  _ensures(return == (present && link ? 1 : (not_directory ? 2 : (denied ? 3 : (conflict ? 4 : 0)))))
{
  if (present && link) return HUB_TARGET_LINK;
  if (not_directory) return HUB_TARGET_FILE;
  if (denied) return HUB_TARGET_UNTRUSTED;
  if (conflict) return HUB_TARGET_OCCUPIED;
  return HUB_PREPARE_FAILED;
}

#endif
