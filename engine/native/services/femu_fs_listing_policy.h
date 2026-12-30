#ifndef FEMU_FS_LISTING_POLICY_H
#define FEMU_FS_LISTING_POLICY_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* A child key contributes its first segment. A missing document needs a descendant, while a collection ID does not. */
static inline bool femu_fs_listing_child(size_t segment, size_t suffix, bool nested_only)
  _ensures(return == (segment > 0 && segment <= suffix && (!nested_only || segment < suffix)))
{
  return segment != 0U && (nested_only ? segment < suffix : segment <= suffix);
}

/* The caller passes SIZE_MAX divided by the size of an entry. Zero means that even the initial allocation or the next doubling would exceed it. */
static inline uint64_t femu_fs_listing_child_capacity(uint64_t current, uint64_t limit)
  _ensures(current == 0 ==> return == (limit >= 16 ? 16 : 0))
  _ensures((current > 0 && (_specint)current * 2 <= limit) ==> (_specint)return == (_specint)current * 2)
  _ensures((current > 0 && (_specint)current * 2 > limit) ==> return == 0)
  _ensures(return <= limit)
{
  if (current == 0U) return limit >= 16U ? 16U : 0U;
  if (current > limit / 2U) return 0U;
  return current * 2U;
}

/* The immediate upper bound on a path ending in '/'. */
static inline bool femu_fs_listing_upper_bound(_array uint8_t *prefix, size_t length)
  _requires(length <= prefix._length)
  _ensures(prefix._length == _old(prefix._length))
  _ensures(return == (length > 0 && _old(prefix[length - 1]) == 47))
  _ensures(return ==> prefix[length - 1] == 48)
  _ensures(_forall(size_t j, (j < prefix._length && (!return || j + 1 != length)) ==> prefix[j] == _old(prefix[j])))
{
  if (length == 0U || prefix[length - 1U] != '/') return false;
  prefix[length - 1U] = '0';
  return true;
}

/* The first word is a field, the second optional word is its direction. Never return an output slot beyond the supplied array. */
static inline bool femu_fs_listing_clause_fits(size_t words, size_t used, size_t capacity)
  _ensures(return == ((words == 1 || words == 2) && used < capacity))
{
  return words > 0U && words <= 2U && used < capacity;
}

#define FEMU_FS_LIST_MISSING_ORDER 1U
#define FEMU_FS_LIST_MISSING_KIND 2U
#define FEMU_FS_LIST_MISSING_INCLUDE 3U

/* A nonempty order wins over a missing collection, even if the order itself is malformed. */
static inline uint32_t femu_fs_listing_missing(bool requested, bool strict, bool kindless, size_t order)
  _ensures(return == (!requested ? 0 : order > 0 ? 1 : !kindless ? 3 : strict ? 2 : 0))
{
  if (!requested) return 0U;
  if (order != 0U) return FEMU_FS_LIST_MISSING_ORDER;
  if (!kindless) return FEMU_FS_LIST_MISSING_INCLUDE;
  return strict ? FEMU_FS_LIST_MISSING_KIND : 0U;
}

/* A kindless query and a partition query only permit the document key in ascending order. */
static inline bool femu_fs_listing_key_order(bool key, bool descending)
  _ensures(return == (key && !descending))
{
  return key && !descending;
}

/* Zero clauses carry no values. Otherwise append an implicit name only when the last order did not already include it. */
static inline uint64_t femu_fs_listing_arity(uint64_t clauses, bool explicit_name, uint64_t limit)
  _ensures((clauses > limit || (clauses == limit && !explicit_name)) ==> return == 0)
  _ensures((clauses <= limit && (clauses == 0 || explicit_name)) ==> return == clauses)
  _ensures((clauses > 0 && !explicit_name && clauses < limit) ==> (_specint)return == (_specint)clauses + 1)
  _ensures(return <= limit)
{
  if (clauses > limit) return 0U;
  if (clauses == 0U || explicit_name) return clauses;
  if (clauses == limit) return 0U;
  return clauses + 1U;
}

/* A nonempty value list must carry exactly one value per effective order, ending in the cursor's own document name. */
static inline bool femu_fs_listing_values_fit(size_t clauses, size_t arity, size_t given, bool same_reference)
  _ensures(return == (given > 0 && clauses > 0 && given == arity && same_reference))
{
  return clauses != 0U && given != 0U && arity == given && same_reference;
}

#define FEMU_FS_LIST_RESUME_EXPLICIT 1U
#define FEMU_FS_LIST_RESUME_IMPLICIT 2U
#define FEMU_FS_LIST_RESUME_NAME 3U
#define FEMU_FS_LIST_RESUME_POSITION 4U

/* The query resumes implicit reference order unless missing parents must be merged before seeking. */
static inline uint32_t femu_fs_listing_resume(bool after, bool show_missing, size_t clauses, size_t values)
  _ensures(return == (!after ? 0 : (!show_missing && clauses == 0) ? 2 : values > 0 ? 1 : clauses == 0 ? 3 : 4))
{
  if (!after) return 0U;
  if (!show_missing && clauses == 0U) return FEMU_FS_LIST_RESUME_IMPLICIT;
  if (values != 0U) return FEMU_FS_LIST_RESUME_EXPLICIT;
  return clauses == 0U ? FEMU_FS_LIST_RESUME_NAME : FEMU_FS_LIST_RESUME_POSITION;
}

/* The query applies value cursors. Only merged missing parents and oversized tokens resume locally. */
static inline bool femu_fs_listing_query_cursor(uint32_t resume)
  _ensures(return == (resume == 1 || resume == 2))
{
  return resume == FEMU_FS_LIST_RESUME_IMPLICIT || resume == FEMU_FS_LIST_RESUME_EXPLICIT;
}

static inline uint32_t femu_fs_listing_lookahead(bool missing, bool local, size_t page)
  _ensures((_specint)return == (!missing && !local && (_specint)page < 4294967295 ? (_specint)page + 1 : 0))
{
  if (missing || local || page >= UINT32_MAX) return 0U;
  return (uint32_t)page + 1U;
}

static inline bool femu_fs_listing_local_cursor(uint32_t resume)
  _ensures(return == (resume == 3 || resume == 4))
{
  return resume == FEMU_FS_LIST_RESUME_NAME || resume == FEMU_FS_LIST_RESUME_POSITION;
}

/* Reserve room for two consecutive groups. Check before adding or multiplying by the caller's element width. */
static inline bool femu_fs_listing_groups_fit(size_t left, size_t right, size_t limit)
  _ensures(return == ((_specint)left + (_specint)right <= (_specint)limit))
{
  return left <= limit && right <= limit - left;
}

/* The number of entries to emit, measured from the first unconsumed entry. */
static inline size_t femu_fs_listing_emit(size_t total, size_t first, size_t requested)
  _ensures(first >= total ==> return == 0)
  _ensures(first < total ==> return == (requested < total - first ? requested : total - first))
  _ensures(first <= total ==> (_specint)first + (_specint)return <= (_specint)total)
  _ensures(return <= requested)
{
  if (first >= total) return 0U;
  size_t remaining = total - first;
  return remaining > requested ? requested : remaining;
}

/* Parameter names are visited backwards. The last alias is final, while the last canonical value is provisional. */
#define FEMU_FS_LIST_PARAMETER_REMEMBER 1U
#define FEMU_FS_LIST_PARAMETER_FINAL 2U

static inline uint32_t femu_fs_listing_bind(bool remembered, bool canonical, bool alias)
  _ensures(return == (alias ? 2 : canonical && !remembered ? 1 : 0))
{
  if (alias) return FEMU_FS_LIST_PARAMETER_FINAL;
  if (remembered || !canonical) return 0U;
  return FEMU_FS_LIST_PARAMETER_REMEMBER;
}

/* A null field suppresses the entire details object. The empty field still carries the description. */
static inline uint32_t femu_fs_listing_detail(bool present, bool named)
  _ensures(return == (!present ? 0 : named ? 2 : 1))
{
  if (!present) return 0U;
  return named ? 2U : 1U;
}

/* A page size may have one optional leading plus. The decimal parser checks the remaining sign and digits, and limits their total width to 24 bytes. */
static inline bool femu_fs_listing_size_prefix(_array const uint8_t *text, size_t n, _out size_t *skip)
  _requires(n <= text._length)
  _ensures(*skip == (n > 0 && text[0] == 43 ? 1 : 0))
  _ensures(*skip <= n)
  _ensures(return == (n > *skip && n - *skip <= 24 && (*skip == 0 || (text[1] != 45 && text[1] != 43))))
{
  *skip = 0U;
  if (n == 0U) return false;
  if (text[0] != '+') return n <= 24U;
  *skip = 1U;
  return n > 1U && n <= 25U && text[1] != '-' && text[1] != '+';
}

/* Only the administrator may bypass either a loaded ruleset or a refusal to run without one. */
static inline bool femu_fs_listing_refused(bool bypass, bool loaded, bool denied)
  _ensures(return == (!bypass && (loaded || denied)))
{
  if (bypass) return false;
  return loaded || denied;
}

/* Count both recognized spellings even when a null or higher-priority alias shadows one of them. */
static inline size_t femu_fs_listing_spellings(bool canonical, bool proto)
  _ensures(return == (canonical ? (proto ? 2 : 1) : (proto ? 1 : 0)))
{
  if (canonical && proto) return 2U;
  return canonical || proto ? 1U : 0U;
}

/* Only the first two ListCollectionIds fields (size and token) fall back to query parameters. */
static inline bool femu_fs_listing_query_default(size_t index, bool present, uint32_t kind)
  _ensures(return == (index < 2 && (!present || kind == 0)))
{
  return index < 2U && (!present || kind == 0U);
}

#endif
