#ifndef FEMU_STORAGE_CONDITIONS_H
#define FEMU_STORAGE_CONDITIONS_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* Scalar decisions of Storage requests (femu_storage.c): preconditions, limits, resumable upload slots, rules and App
 * Check routes. */

/* The answer to a request's generation preconditions: 0 go on, 1 not modified, 2 failed. An absent object satisfies only
 * `ifGenerationMatch=0`; on a present one a failed match comes before a not-match. */
static inline uint32_t femu_storage_precondition(bool present, uint64_t generation, uint64_t metageneration, bool has_match,
                                                 uint64_t match, bool has_meta_match, uint64_t meta_match, bool has_not,
                                                 uint64_t not_match, bool has_meta_not, uint64_t meta_not_match)
  _ensures(!present ==> return == (((!has_match || match == 0) && !has_meta_match && !has_not && !has_meta_not) ? 0 : 2))
  _ensures(present ==> return == (((has_match && generation != match) || (has_meta_match && metageneration != meta_match)) ? 2
                                  : ((has_not && generation == not_match) ||
                                     (has_meta_not && metageneration == meta_not_match)) ? 1 : 0))
{
  if (!present) return (!has_match || match == 0U) && !has_meta_match && !has_not && !has_meta_not ? 0U : 2U;
  if (has_match && generation != match) return 2U;
  if (has_meta_match && metageneration != meta_match) return 2U;
  if (has_not && generation == not_match) return 1U;
  return has_meta_not && metageneration == meta_not_match ? 1U : 0U;
}

/* The size limit of the legacy resumable spool: the configured limit, or the spool's own ceiling when none is set or the
 * limit is larger. Ordinary uploads use `femu_storage_object_limit`, which has no ceiling. */
static inline uint64_t femu_storage_spool_limit(uint64_t configured, uint64_t ceiling)
  _ensures(return == ((configured != 0 && configured < ceiling) ? configured : ceiling))
{
  return configured != 0U && configured < ceiling ? configured : ceiling;
}

/* An object version that a page cursor has passed already: `name_order` compares its name with the cursor's, and within
 * the same name older generations come first. A cursor at a prefix has passed no version of that name. */
static inline bool femu_storage_before_cursor(int name_order, bool cursor_prefix, uint64_t generation,
                                              uint64_t cursor_generation)
  _ensures(return == (name_order < 0 || (name_order == 0 && !cursor_prefix && generation < cursor_generation)))
{
  if (name_order != 0) return name_order < 0;
  return !cursor_prefix && generation < cursor_generation;
}

/* A Firebase request is judged by rules: the bucket has a ruleset, or targets are configured and the project is not a
 * demo project under the emulator profile. */
static inline bool femu_storage_rules_apply(bool has_ruleset, bool has_targets, bool strict, bool demo_project)
  _ensures(return == (has_ruleset || (has_targets && (strict || !demo_project))))
{
  return has_ruleset || (has_targets && (strict || !demo_project));
}

/* An upload slot that may answer to an id of `want_len` bytes: in use, of the wanted kind, not a multipart (XML) upload
 * (whose ids start with `x`), and with an id of that length. */
static inline bool femu_storage_slot_open(uint8_t first, bool in_use, bool kind_matches, size_t id_len, size_t want_len)
  _ensures(return == (want_len > 0 && first != 120 && in_use && kind_matches && id_len == want_len))
{
  return want_len > 0U && first != 120U && in_use && kind_matches && id_len == want_len;
}

#define FEMU_STORAGE_AC_FB_BUCKET 2
#define FEMU_STORAGE_AC_FB_OBJECT 3
#define FEMU_STORAGE_AC_LIST_BUCKETS 4
#define FEMU_STORAGE_AC_LIST 5
#define FEMU_STORAGE_AC_OBJECT 8
#define FEMU_STORAGE_AC_COPY 11
#define FEMU_STORAGE_AC_UPLOAD 12
#define FEMU_STORAGE_AC_XML 13
#define FEMU_STORAGE_AC_FORM 14

/* The route answers in the JSON API's dialect. */
static inline bool femu_storage_ac_json(uint32_t route)
  _ensures(return == (route >= 4 && route <= 12))
{
  return route >= 4U && route <= 12U;
}

/* The operation App Check meters a route as: 0 request, 1 read, 2 delete, 3 upload, 4 list. */
static inline uint32_t femu_storage_ac_operation(uint32_t route, bool get, bool write, bool del)
  _ensures((route == 3 || route == 8) ==> return == (get ? 1 : del ? 2 : 3))
  _ensures(route == 13 ==> return == (get ? 1 : write ? 3 : 0))
  _ensures((route == 11 || route == 12 || route == 14) ==> return == (write ? 3 : 0))
  _ensures(route == 2 ==> return == (write ? 3 : 4))
  _ensures(route == 5 ==> return == 4)
  _ensures((route != 2 && route != 3 && route != 5 && route != 8 && (route < 11 || route > 14)) ==> return == 0)
{
  if (route == 3U || route == 8U) return get ? 1U : del ? 2U : 3U;
  if (route == 13U && get) return 1U;
  if ((route == 2U || (route >= 11U && route <= 14U)) && write) return 3U;
  return route == 2U || route == 5U ? 4U : 0U;
}

/* A CRC32C as the four bytes of `x-goog-hash`, high byte first. */
static inline void femu_storage_be32_put(uint32_t value, _array uint8_t *out)
  _requires(out._length == 4)
  _ensures(out._length == 4)
  _ensures((_specint)out[0] * 16777216 + (_specint)out[1] * 65536 + (_specint)out[2] * 256 + (_specint)out[3] == (_specint)value)
{
  out[0] = (uint8_t)(value / 16777216U);
  out[1] = (uint8_t)((value / 65536U) % 256U);
  out[2] = (uint8_t)((value / 256U) % 256U);
  out[3] = (uint8_t)(value % 256U);
}

#endif
