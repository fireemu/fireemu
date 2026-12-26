#ifndef FEMU_CLI_DOCTOR_RULES_H
#define FEMU_CLI_DOCTOR_RULES_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

enum { FEMU_DOCTOR_OFFLINE, FEMU_DOCTOR_EXPORT, FEMU_DOCTOR_CONNECT, FEMU_DOCTOR_USAGE };
static inline uint32_t femu_doctor_mode(int32_t argc, bool export_dir, bool connect)
  _ensures(return == (argc == 2 ? 0 : argc == 3 && connect ? 2 : argc != 4 ? 3 : export_dir ? 1 : connect ? 2 : 3))
{
  if (argc == 2) return FEMU_DOCTOR_OFFLINE;
  if (argc == 3 && connect) return FEMU_DOCTOR_CONNECT;
  if (argc != 4) return FEMU_DOCTOR_USAGE;
  if (export_dir) return FEMU_DOCTOR_EXPORT;
  return connect ? FEMU_DOCTOR_CONNECT : FEMU_DOCTOR_USAGE;
}

enum { FEMU_DOCTOR_NODE_OK, FEMU_DOCTOR_NODE_ABSENT, FEMU_DOCTOR_NODE_PROBLEM };
static inline uint32_t femu_doctor_node_status(bool found, bool failures, bool configured)
  _ensures(return == (found ? 0 : failures || configured ? 2 : 1))
{
  if (found) return FEMU_DOCTOR_NODE_OK;
  return failures || configured ? FEMU_DOCTOR_NODE_PROBLEM : FEMU_DOCTOR_NODE_ABSENT;
}

/* A dirname without any slash becomes empty. Keep the slash when it is the root. */
static inline size_t femu_doctor_parent_end(_array const uint8_t *s, size_t n)
  _requires(n <= s._length)
  _ensures(return <= n)
  _ensures(return == 0 ==> _forall(size_t j, j < n ==> s[j] != 47))
  _ensures(return != 0 ==> ((return == 1 && s[0] == 47) || (return < n && s[return] == 47)))
  _ensures(_forall(size_t j, return < j && j < n ==> s[j] != 47))
{
  size_t i = n;
  while (i > 0U)
    _invariant(i <= n && n <= s._length)
    _invariant(_forall(size_t j, i <= j && j < n ==> s[j] != 47))
    _decreases(i)
  {
    if (s[i - 1U] == 47U) return i == 1U ? 1U : i - 1U;
    i--;
  }
  return 0U;
}

#define FEMU_DOCTOR_TRAILING(s, i) (s[i] == 47 || (i > 0 && s[i] == 46 && s[i - 1] == 47))
static inline size_t femu_doctor_export_end(_array const uint8_t *s, size_t n)
  _requires(n <= s._length)
  _ensures(return <= n && (n == 0 || return > 0))
  _ensures(return <= 1 || !FEMU_DOCTOR_TRAILING(s, return - 1))
  _ensures(_forall(size_t j, return <= j && j < n ==> FEMU_DOCTOR_TRAILING(s, j)))
{
  size_t i = n;
  while (i > 1U)
    _invariant(i <= n && n <= s._length && (n == 0 || i > 0))
    _invariant(_forall(size_t j, i <= j && j < n ==> FEMU_DOCTOR_TRAILING(s, j)))
    _decreases(i)
  {
    if (!FEMU_DOCTOR_TRAILING(s, i - 1U)) return i;
    i--;
  }
  return i;
}

/* Keep the error priority and the distinction between a private directory and a shared sticky parent. */
enum { FEMU_DOCTOR_PRIVATE, FEMU_DOCTOR_FOREIGN, FEMU_DOCTOR_WRITABLE, FEMU_DOCTOR_SHARED };
static inline uint32_t femu_doctor_ancestor(bool root, bool self, bool writable, bool sticky)
  _ensures(return == (!root && !self ? 1 : writable && (!root || !sticky) ? 2 : writable ? 3 : 0))
{
  if (!root && !self) return FEMU_DOCTOR_FOREIGN;
  if (!writable) return FEMU_DOCTOR_PRIVATE;
  return root && sticky ? FEMU_DOCTOR_SHARED : FEMU_DOCTOR_WRITABLE;
}

enum { FEMU_DOCTOR_UP, FEMU_DOCTOR_UP_MISSING, FEMU_DOCTOR_UP_LINKED };
static inline uint32_t femu_doctor_ascent(bool missing, bool own_path, bool linked)
  _ensures(return == (missing ? 1 : own_path && linked ? 2 : 0))
{
  if (missing) return FEMU_DOCTOR_UP_MISSING;
  return own_path && linked ? FEMU_DOCTOR_UP_LINKED : FEMU_DOCTOR_UP;
}

enum { FEMU_DOCTOR_KEEP_MISSING, FEMU_DOCTOR_STAT_FAILED, FEMU_DOCTOR_DANGLING };
static inline uint32_t femu_doctor_missing(bool missing, bool not_found, bool own_path)
  _ensures(return == (!missing && !not_found ? 1 : !own_path ? 2 : 0))
{
  if (!missing && !not_found) return FEMU_DOCTOR_STAT_FAILED;
  return own_path ? FEMU_DOCTOR_KEEP_MISSING : FEMU_DOCTOR_DANGLING;
}

static inline bool femu_doctor_link_trusted(bool root, bool self, bool shared_parent)
  _ensures(return == (root || (self && !shared_parent)))
{
  return root || (self && !shared_parent);
}

enum { FEMU_DOCTOR_DIRECTORY, FEMU_DOCTOR_SYMLINK, FEMU_DOCTOR_NON_DIR, FEMU_DOCTOR_OWNER, FEMU_DOCTOR_MODE };
static inline uint32_t femu_doctor_target(bool link, bool directory, bool shared, bool foreign, bool writable)
  _ensures(return == (link ? 1 : !directory ? 2 : shared && foreign ? 3 : shared && writable ? 4 : 0))
{
  if (link) return FEMU_DOCTOR_SYMLINK;
  if (!directory) return FEMU_DOCTOR_NON_DIR;
  if (shared && foreign) return FEMU_DOCTOR_OWNER;
  return shared && writable ? FEMU_DOCTOR_MODE : FEMU_DOCTOR_DIRECTORY;
}

enum { FEMU_DOCTOR_ACCEPT, FEMU_DOCTOR_OCCUPIED, FEMU_DOCTOR_DISPLACED };
static inline uint32_t femu_doctor_content(bool empty, bool manifest, bool interrupted)
  _ensures(return == (empty || manifest ? 0 : interrupted ? 2 : 1))
{
  if (empty || manifest) return FEMU_DOCTOR_ACCEPT;
  return interrupted ? FEMU_DOCTOR_DISPLACED : FEMU_DOCTOR_OCCUPIED;
}

static inline bool femu_doctor_quantity(bool unsigned_kind, bool signed_kind, uint64_t u, int64_t i, bool positive)
  _ensures(return == (unsigned_kind ? !positive || u != 0 : signed_kind && (positive ? i > 0 : i >= 0)))
{
  if (unsigned_kind) return !positive || u != 0U;
  if (!signed_kind) return false;
  return positive ? i > 0 : i >= 0;
}

/* UTF-8 continuation bytes consume no extra display column. The caller stops when the field is full. */
static inline size_t femu_doctor_padding(size_t remaining, uint8_t byte)
  _ensures(return == (remaining > 0 && (byte < 128 || byte >= 192) ? remaining - 1 : remaining))
{
  if (remaining == 0U || (byte >= 128U && byte < 192U)) return remaining;
  return remaining - 1U;
}

static inline uint64_t femu_doctor_poll_delay(int64_t ns)
  _ensures((_specint)return == (ns <= 0 ? 0 : ((_specint)ns + 999999) / 1000000))
{
  if (ns <= 0) return 0U;
  return ((uint64_t)ns + 999999U) / 1000000U;
}

/* Reserve a probe byte to distinguish end of stream at 16 MiB from a longer stream. */
static inline uint32_t femu_doctor_grow(uint32_t cap)
  _ensures(return == (cap == 0 ? 8192 : cap > 8388608 ? 16777217 : 2 * cap))
  _ensures(cap <= 16777216 ==> cap < return && return <= 16777217)
{
  if (cap == 0U) return 8192U;
  if (cap > 8388608U) return 16777217U;
  return 2U * cap;
}

#define FEMU_DOCTOR_TOKEN(c) (((c) >= 65 && (c) <= 90) || ((c) >= 97 && (c) <= 122) || ((c) >= 48 && (c) <= 57) || (c) == 45 || (c) == 95 || (c) == 46)
static inline bool femu_doctor_token_byte(uint8_t c)
  _ensures(return == FEMU_DOCTOR_TOKEN(c))
{
  if (c >= 65U && c <= 90U) return true;
  if (c >= 97U && c <= 122U) return true;
  if (c >= 48U && c <= 57U) return true;
  return c == 45U || c == 95U || c == 46U;
}

static inline bool femu_doctor_token(_array const uint8_t *s, size_t n)
  _requires(n <= s._length)
  _ensures(return == _forall(size_t j, j < n ==> FEMU_DOCTOR_TOKEN(s[j])))
{
  size_t i = 0U;
  while (i < n)
    _invariant(i <= n && n <= s._length)
    _invariant(_forall(size_t j, j < i ==> FEMU_DOCTOR_TOKEN(s[j])))
    _decreases(n - i)
  {
    if (!femu_doctor_token_byte(s[i])) return false;
    i++;
  }
  return true;
}

/* An ACL allow entry is acceptable only if its qualifier resolves to a user owned by root or the caller. */
static inline bool femu_doctor_acl_principal(bool resolved, bool user, bool root, bool self)
  _ensures(return == (resolved && user && (root || self)))
{
  return resolved && user && (root || self);
}

/* A truncated link or an empty reply cannot safely be used as a path. */
static inline uint64_t femu_doctor_link_length(int64_t received, uint64_t capacity)
  _ensures((_specint)return == (received > 0 && (_specint)received < (_specint)capacity ? (_specint)received : 0))
{
  if (received <= 0 || (uint64_t)received >= capacity) return 0U;
  return (uint64_t)received;
}

/* Reject a replaced entry before following the open descriptor into another mount. */
static inline bool femu_doctor_entry_matches(bool inspected, bool same_device, bool same_inode)
  _ensures(return == (inspected && same_device && same_inode))
{
  return inspected && same_device && same_inode;
}

#endif
