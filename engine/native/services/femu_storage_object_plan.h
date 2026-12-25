#ifndef FEMU_STORAGE_OBJECT_PLAN_H
#define FEMU_STORAGE_OBJECT_PLAN_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* A quoted validator may have the weak prefix. Return the number of leading bytes to skip. */
static inline size_t femu_storage_validator_prefix(_array const uint8_t *s, size_t n)
  _requires(n <= s._length)
  _ensures(return == (n >= 4 && s[0] == 87 && s[1] == 47 && s[2] == 34 && s[n-1] == 34 ? 3 :
                      n >= 2 && s[0] == 34 && s[n-1] == 34 ? 1 : 0))
  _ensures(return == 0 || return < n)
{
  if (n >= 4U && s[0] == 'W' && s[1] == '/' && s[2] == '"' && s[n-1U] == '"') return 3U;
  if (n >= 2U && s[0] == '"' && s[n-1U] == '"') return 1U;
  return 0U;
}

static inline bool femu_storage_ui_guard(bool patch, bool forwarded)
  _ensures(return == (patch && forwarded))
{
  return patch && forwarded;
}

/* A negative Match can never succeed. A negative NotMatch is absent, while an unreadable parameter is a 400. */
static inline uint32_t femu_storage_guard_kind(bool supplied, bool parsed, int64_t number, bool negative_test, _out uint64_t *value)
  _ensures(return == (!supplied ? 0 : !parsed ? 1 : number < 0 && negative_test ? 0 : 2))
  _ensures(return != 2 ==> *value == 0)
  _ensures(return == 2 && number < 0 ==> *value == 18446744073709551615ULL)
  _ensures(return == 2 && number >= 0 ==> (_specint)*value == (_specint)number)
{
  if (!supplied || !parsed || (number < 0 && negative_test)) {
    *value = 0ULL;
    return supplied && !parsed ? 1U : 0U;
  }
  *value = number < 0 ? 18446744073709551615ULL : (uint64_t)number;
  return 2U;
}

/* A 304 has an empty media (1) or JSON (2) body. The two 412 representations are HTML (3) and JSON (4). */
static inline uint32_t femu_storage_guard_reply(uint32_t outcome, bool media)
  _ensures(return == (outcome == 1 ? (media ? 1 : 2) : (media ? 3 : 4)))
{
  if (outcome == 1U) return media ? 1U : 2U;
  return media ? 3U : 4U;
}

/* Strict GET hides unreadable names (0). The other actions are read (1), delete (2), patch (3) and replace (4). */
static inline uint32_t femu_storage_object_method(uint32_t verb, bool strict, bool unreadable)
  _ensures(return == (verb == 1 ? (strict && unreadable ? 0 : 1) : verb == 3 ? 2 : verb == 2 ? 3 : 4))
{
  if (verb == 1U) return strict && unreadable ? 0U : 1U;
  if (verb == 3U) return 2U;
  return verb == 2U ? 3U : 4U;
}

/* Route a missing object to JSON (1) or media (2), a read to metadata (3) or media (4 or 5), or continue the mutation (6). */
static inline uint32_t femu_storage_object_reply(bool found, bool read, bool media, bool strict)
  _ensures(return == (!found ? (read && media ? 2 : 1) : !read ? 6 : !media ? 3 : strict ? 5 : 4))
{
  if (!found) return read && media ? 2U : 1U;
  if (!read) return 6U;
  if (!media) return 3U;
  return strict ? 5U : 4U;
}

/* Metadata errors precede a failed guard, which precedes the custom metadata size check on PATCH. */
static inline uint32_t femu_storage_patch_outcome(bool refused, uint32_t guard, bool patch, size_t size)
  _ensures(return == (refused ? 1 : guard != 0 ? 2 : patch && size > 8192 ? 3 : 0))
{
  if (refused) return 1U;
  if (guard != 0U) return 2U;
  return patch && size > 8192U ? 3U : 0U;
}

/* A successful patch advances the metageneration. The ACL only applies to the live generation under strict. */
static inline uint64_t femu_storage_patch_next(uint64_t generation, bool strict, bool archived, _out bool *acl)
  _ensures(*acl == (strict && !archived))
  _ensures(generation < 18446744073709551615ULL ==> (_specint)return == (_specint)generation + 1)
  _ensures(generation == 18446744073709551615ULL ==> return == 0)
{
  *acl = strict && !archived;
  return generation == 18446744073709551615ULL ? 0ULL : generation + 1ULL;
}

/* An explicit array overrides the predefined ACL. An omitted ACL leaves the bit alone on a patch. */
static inline bool femu_storage_acl_public(bool previous, bool supplied, bool public_read, bool default_private,
                                         bool array, bool grants)
  _ensures(return == (array ? grants : supplied ? public_read : default_private ? false : previous))
{
  if (array) return grants;
  if (supplied) return public_read;
  return previous && !default_private;
}

/* A strict ACL insert distinguishes missing fields (1) and an invalid entity or role (2). Only allUsers READER grants access (3). */
static inline uint32_t femu_storage_acl_verdict(bool strict, bool entity, bool role, bool valid, bool owner, bool reader, bool everyone)
  _ensures(return == (!strict ? 0 : !entity || !role ? 1 : !valid || (!owner && !reader) ? 2 : reader && everyone ? 3 : 0))
{
  if (!strict) return 0U;
  if (!entity || !role) return 1U;
  if (!valid || (!owner && !reader)) return 2U;
  return reader && everyone ? 3U : 0U;
}

/* An insert updates metadata even when the grant is unchanged. A deletion writes only when it revokes public access. */
static inline bool femu_storage_acl_mutation(bool deleting, bool everyone, bool previous, bool grant, _out bool *next)
  _ensures(return == (!deleting || (everyone && previous)))
  _ensures(*next == (deleting ? previous && !everyone : previous || grant))
{
  if (deleting) {
    *next = previous && !everyone;
    return previous && everyone;
  }
  *next = previous || grant;
  return true;
}

/* The only cross-project copy credential is one unambiguous owner header. */
static inline bool femu_storage_copy_access(bool same_project, size_t count, bool owner)
  _ensures(return == (same_project || (count == 1 && owner)))
{
  return same_project || (count == 1U && owner);
}

/* Inspect the forwarded type only for an empty copyTo under strict. rewriteTo does not need a lookup. */
static inline bool femu_storage_copy_empty(bool strict, bool rewrite, size_t length)
  _ensures(return == (strict && !rewrite && length == 0))
{
  return strict && !rewrite && length == 0U;
}

/* Keep accepted metadata (0), report OOM (1) or unmaterialized valid JSON (2), and ignore malformed optional JSON (3). */
static inline uint32_t femu_storage_copy_metadata(bool parsed, bool oom, bool valid)
  _ensures(return == (parsed ? 0 : oom ? 1 : valid ? 2 : 3))
{
  if (parsed) return 0U;
  if (oom) return 1U;
  return valid ? 2U : 3U;
}

/* A copy with a nonempty custom metadata object drops inherited tokens and custom fields together. */
static inline bool femu_storage_copy_reset(uint32_t kind, size_t members)
  _ensures(return == (kind == 6 && members > 0))
{
  return kind == 6U && members != 0U;
}

/* Preserve the exact prefix before the closing brace for owner injection. All precision arguments to the formatter must fit int. */
static inline uint32_t femu_storage_copy_reply(bool strict, bool rewrite, size_t length, size_t limit, _out size_t *prefix)
  _ensures(return == (strict && length > 0 ? (length - 1 > limit ? 0 : rewrite ? 4 : 2)
                                         : rewrite ? (length > limit ? 0 : 3) : 1))
  _ensures(*prefix <= limit)
  _ensures(return == 2 || return == 4 ==> (_specint)*prefix + 1 == length)
  _ensures(return != 2 && return != 4 ==> *prefix == 0)
{
  if (strict && length != 0U && length - 1U <= limit) {
    *prefix = length - 1U;
    return rewrite ? 4U : 2U;
  }
  *prefix = 0U;
  if (strict && length != 0U) return 0U;
  if (rewrite && length > limit) return 0U;
  return rewrite ? 3U : 1U;
}

#endif
