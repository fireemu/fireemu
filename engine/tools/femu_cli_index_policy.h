#ifndef FEMU_CLI_INDEX_POLICY_H
#define FEMU_CLI_INDEX_POLICY_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

#define CLI_MEMBER_OMIT 0U
#define CLI_MEMBER_KEEP 1U
#define CLI_MEMBER_REPLACE 2U
#define CLI_MEMBER_INSERT_BEFORE 3U

/* When replacing a sorted key, insert it once and drop any equal old members. */
static inline uint32_t cli_index_member(bool inserted, int cmp)
  _ensures(return == (inserted || cmp < 0 ? (cmp == 0 ? 0 : 1) : cmp == 0 ? 2 : 3))
  _ensures((return >= 2) == (!inserted && cmp >= 0))
  _ensures((return == 1 || return == 3) == (cmp != 0))
{
  if (!inserted && cmp >= 0) return cmp == 0 ? CLI_MEMBER_REPLACE : CLI_MEMBER_INSERT_BEFORE;
  return cmp == 0 ? CLI_MEMBER_OMIT : CLI_MEMBER_KEEP;
}

/* Advance both counts only if there is room for the item, its key and the report counter. */
static inline bool cli_index_advance(size_t count, size_t capacity, size_t added, size_t limit,
                                     _out size_t *next_count, _out size_t *next_added)
  _ensures(return == (count < capacity && added < limit))
  _ensures((_specint)*next_count == (_specint)count + (return ? 1 : 0))
  _ensures((_specint)*next_added == (_specint)added + (return ? 1 : 0))
  _ensures(return ==> *next_count <= capacity && *next_added <= limit)
{
  if (count >= capacity || added >= limit) {
    *next_count = count;
    *next_added = added;
    return false;
  }
  *next_count = count + 1U;
  *next_added = added + 1U;
  return true;
}

#define CLI_REPORT_DROPPED 0U
#define CLI_REPORT_COMPOSITE 1U
#define CLI_REPORT_OVERRIDE 2U

/* The overflow counter is never a fragment and must not be parsed as one. */
static inline uint32_t cli_index_report(uint64_t dropped, size_t offset)
  _ensures(return == (dropped > 0 ? 0 : offset == 0 ? 1 : 2))
  _ensures((return == 2) == (dropped == 0 && offset > 0))
{
  if (dropped) return CLI_REPORT_DROPPED;
  return offset ? CLI_REPORT_OVERRIDE : CLI_REPORT_COMPOSITE;
}

static inline bool cli_index_target(bool explicit_file, bool default_db, bool same_project, bool same_database)
  _ensures(return == ((explicit_file || default_db) && same_project && same_database))
  _ensures(return && !default_db ==> explicit_file)
{
  if (!explicit_file && !default_db) return false;
  return same_project && same_database;
}

#define CLI_INDEX_REJECT 0U
#define CLI_INDEX_NEW 1U
#define CLI_INDEX_READ 2U

/* Nonregular and oversized files must not be replaced. Only ENOENT permits creating a new file. */
static inline uint32_t cli_index_input(bool exists, bool regular, int64_t bytes, int64_t limit, bool not_found)
  _ensures(return == (exists ? (regular && bytes <= limit ? 2 : 0) : not_found ? 1 : 0))
  _ensures((return == 2) == (exists && regular && bytes <= limit))
{
  if (!exists) return not_found ? CLI_INDEX_NEW : CLI_INDEX_REJECT;
  return regular && bytes <= limit ? CLI_INDEX_READ : CLI_INDEX_REJECT;
}

#define CLI_INDEX_FAILED 0U
#define CLI_INDEX_UNCHANGED 1U
#define CLI_INDEX_CREATE 2U
#define CLI_INDEX_REPLACE 3U

/* Stage a write only for new entries. Existing files require an identity check before replacement. */
static inline uint32_t cli_index_output(bool merged, size_t added, bool exists)
  _ensures(return == (!merged ? 0 : added == 0 ? 1 : exists ? 3 : 2))
  _ensures((return >= 2) == (merged && added > 0))
  _ensures((return == 3) == (merged && added > 0 && exists))
{
  if (!merged) return CLI_INDEX_FAILED;
  if (!added) return CLI_INDEX_UNCHANGED;
  return exists ? CLI_INDEX_REPLACE : CLI_INDEX_CREATE;
}

/* Recheck the parent and the original regular file after staging. Creation still uses a no-replace operation. */
static inline uint32_t cli_index_commit(uint32_t plan, bool same_parent, bool regular, bool same_device, bool same_inode)
  _ensures(return == (same_parent && plan == 2 ? 2 :
                       same_parent && plan == 3 && regular && same_device && same_inode ? 3 : 0))
  _ensures(return == 3 ==> same_parent && regular && same_device && same_inode)
  _ensures(return != 0 ==> return == plan)
{
  if (!same_parent) return CLI_INDEX_FAILED;
  if (plan == CLI_INDEX_CREATE) return CLI_INDEX_CREATE;
  if (plan != CLI_INDEX_REPLACE || !regular || !same_device || !same_inode) return CLI_INDEX_FAILED;
  return CLI_INDEX_REPLACE;
}

#endif
