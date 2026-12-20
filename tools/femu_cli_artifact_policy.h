#ifndef FEMU_CLI_ARTIFACT_POLICY_H
#define FEMU_CLI_ARTIFACT_POLICY_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"
#include "femu_hub_policy.h"
#include "femu_cli_suite_policy.h"

static inline bool artifact_acl_principal(bool mapped, int32_t kind, int32_t user_kind, uint64_t id, uint64_t self)
  _ensures(return == (mapped && kind == user_kind && (id == 0 || id == self)))
{
  return mapped && kind == user_kind && (id == 0 || id == self);
}

/* Root-owned links are accepted even in a shared directory. Our own links require a private holder. */
static inline bool artifact_link_owner(uint64_t owner, uint64_t self, uint32_t holder_mode)
  _ensures(return == (owner == 0 || (owner == self && (holder_mode & 18) == 0)))
{
  return owner == 0 || (owner == self && (holder_mode & 022U) == 0);
}

static inline bool artifact_directory(bool directory, uint64_t owner, uint64_t self, bool parent, bool sticky, bool shared)
  _ensures(return == (directory && (owner == 0 || owner == self) && (!shared || (parent && owner == 0 && sticky))))
{
  if (!directory) return false;
  return femu_hub_trusted_directory(owner == 0 || owner == self, shared, parent && owner == 0 && sticky);
}

static inline bool artifact_identity(uint64_t device, uint64_t inode, uint64_t expected_device, uint64_t expected_inode)
  _ensures(return == (device == expected_device && inode == expected_inode))
{
  return device == expected_device && inode == expected_inode;
}

/* Root is reached only by observing the same identity twice. A shared ancestor remains relevant all the way up. */
static inline bool artifact_parent_step(bool previous, bool same, bool shared, bool *history)
  _ensures(return == (previous && same))
  _ensures(*history == (_old(*history) || shared))
{
  *history = *history || shared;
  return previous && same;
}

/* A previously observed shared path makes a present target require another ownership check. */
static inline bool artifact_trust_history(bool observed, bool pinned, bool present, _out bool *shared)
  _ensures(*shared == (observed || pinned))
  _ensures(return == (present && (observed || pinned)))
{
  *shared = observed || pinned;
  return present && *shared;
}

/* Only a complete first component common to the newly created path and the exit path advances the pin. */
static inline bool artifact_pin_step(_array const uint8_t *missing, size_t len,
                                     _array const uint8_t *part, size_t width, _out size_t *next)
  _requires(len <= missing._length && width <= part._length)
  _ensures(return == (width > 0 && width <= len && (width == len || missing[width] == 47) &&
                      _forall(size_t k, k < width ==> part[k] != 47 && missing[k] == part[k])))
  _ensures(*next == (return ? (width < len ? width + 1 : width) : 0))
  _ensures(return ==> *next > 0 && *next <= len)
{
  *next = 0;
  if (!width || width > len || (width < len && missing[width] != '/')) return false;
  size_t i = 0;
  while (i < width)
    _invariant(i <= width && width <= len && len <= missing._length && width <= part._length)
    _invariant(width > 0 && (width == len || missing[width] == 47) && *next == 0)
    _invariant(_forall(size_t k, k < i ==> part[k] != 47 && missing[k] == part[k]))
    _decreases(width - i)
  {
    if (part[i] == '/' || missing[i] != part[i]) return false;
    ++i;
  }
  *next = width < len ? width + 1 : width;
  return true;
}

enum { ART_TARGET_REFUSE, ART_TARGET_ALLOW, ART_TARGET_CHECK_AUTH };

static inline uint32_t artifact_target_action(bool empty, bool regular_manifest, bool auth_only)
  _ensures(return == (empty ? 1 : (!regular_manifest ? 0 : (auth_only ? 2 : 1))))
{
  if (empty) return ART_TARGET_ALLOW;
  if (!regular_manifest) return ART_TARGET_REFUSE;
  return auth_only ? ART_TARGET_CHECK_AUTH : ART_TARGET_ALLOW;
}

enum { ART_KEEP, ART_REPLACE, ART_CHECK_METADATA };

/* Named database exports are managed only after the regular metadata file has been confirmed. */
static inline uint32_t artifact_managed_action(uint32_t sections, bool manifest, bool auth, bool storage,
                                              bool database, bool firestore, bool named)
  _ensures(return == (manifest ? 1 : (auth ? ((sections & 1) != 0 ? 1 : 0) :
                      (storage ? ((sections & 4) != 0 ? 1 : 0) : (database ? ((sections & 8) != 0 ? 1 : 0) :
                      ((sections & 2) == 0 ? 0 : (firestore ? 1 : (named ? 2 : 0))))))))
{
  if (manifest) return ART_REPLACE;
  if (auth) return sections & ART_AUTH ? ART_REPLACE : ART_KEEP;
  if (storage) return sections & ART_STORAGE ? ART_REPLACE : ART_KEEP;
  if (database) return sections & ART_DATABASE ? ART_REPLACE : ART_KEEP;
  if (!(sections & ART_FIRESTORE)) return ART_KEEP;
  if (firestore) return ART_REPLACE;
  return named ? ART_CHECK_METADATA : ART_KEEP;
}

enum { ART_VISIT, ART_DEFER_MANIFEST, ART_SKIP_MANAGED, ART_BAD_TYPE, ART_ENTRY_LIMIT };

/* During removal the root manifest goes last. During copying, reject special files before considering managed names. */
static inline uint32_t artifact_walk_action(bool copying, bool top, bool regular, bool directory,
                                           bool manifest, bool managed, size_t *entries)
  _ensures(return == (!copying ? (top && regular && manifest ? 1 : 0) :
                      (!regular && !directory ? 3 : (top && managed ? 2 : (_old(*entries) == 0 ? 4 : 0)))))
  _ensures(*entries == (copying && return == 0 ? _old(*entries) - 1 : _old(*entries)))
  _ensures(copying && return == 0 ==> _old(*entries) > 0)
{
  if (!copying) return top && regular && manifest ? ART_DEFER_MANIFEST : ART_VISIT;
  if (!regular && !directory) return ART_BAD_TYPE;
  if (top && managed) return ART_SKIP_MANAGED;
  if (!*entries) return ART_ENTRY_LIMIT;
  --*entries;
  return ART_VISIT;
}

/* Different parents are independent. The same name under one parent must agree on both occupancy and identity. */
static inline bool artifact_snapshot_consistent(bool same_parent, bool present, bool previous, bool same_target)
  _ensures(return == (!same_parent || (present == previous && (!present || same_target))))
{
  return !same_parent || (present == previous && (!present || same_target));
}

enum { ART_PUBLISHED, ART_AUTH_CLEANUP_FAILED, ART_CLEANUP_FAILED, ART_UPDATE_EXIT };

static inline uint32_t artifact_publication_result(bool displaced, bool cleaned, bool auth_only, bool same)
  _ensures(return == (displaced && !cleaned ? (auth_only ? 1 : 2) : (same ? 3 : 0)))
{
  if (displaced && !cleaned) return auth_only ? ART_AUTH_CLEANUP_FAILED : ART_CLEANUP_FAILED;
  return same ? ART_UPDATE_EXIT : ART_PUBLISHED;
}

#endif
