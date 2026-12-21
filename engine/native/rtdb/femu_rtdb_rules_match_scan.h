#ifndef FEMU_RTDB_RULES_MATCH_SCAN_H
#define FEMU_RTDB_RULES_MATCH_SCAN_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* Each entry is the length of the longest proper prefix which is also a suffix at this position. */
typedef struct {
  uint64_t length;
} femu_rtdb_match_border_t;

/* The failure link at i extends the proper prefix of the previous position. Every fallback considers a shorter prefix. The search result is the first accepting transition, independent of the allocated table. */
_include_pulse(RtdbRulesMatch,
  let rec border (#a:eqtype) (pat:Seq.seq a) (i:nat)
    : Tot (r:nat{r <= i}) (decreases i) =
    if i = 0 || i >= Seq.length pat then 0
    else advance pat (Seq.index pat i) (border pat (i - 1))
  and advance (#a:eqtype) (pat:Seq.seq a) (c:a) (k:nat)
    : Tot (r:nat{r <= k + 1}) (decreases k) =
    if k >= Seq.length pat then 0
    else if Seq.index pat k = c then k + 1
    else if k = 0 then 0
    else advance pat c (border pat (k - 1))
  let rec first (#a:eqtype) (src pat:Seq.seq a) (i k:nat)
    : Tot nat (decreases (if i < Seq.length src then Seq.length src - i else 0)) =
    if i >= Seq.length src then Seq.length src
    else let j = advance pat (Seq.index src i) k in
         if j = Seq.length pat && j <= i + 1 then i + 1 - j else first src pat (i + 1) j
);

#define FEMU_RTDB_MATCH_BORDER(j) ((_specint)_inline_pulse(RtdbRulesMatch.border (reveal val_pat) (SizeT.v $(j))))
#define FEMU_RTDB_MATCH_ADVANCE(k) ((_specint)_inline_pulse(RtdbRulesMatch.advance (reveal val_pat) $(c) (SizeT.v $(k))))
#define FEMU_RTDB_MATCH_FIRST(i, k) ((_specint)_inline_pulse(RtdbRulesMatch.first (reveal val_src) (reveal val_pat) (SizeT.v $(i)) (SizeT.v $(k))))

/* Follow the already-built portion of the failure links, then take at most one new symbol. */
static inline size_t femu_rtdb_match_bytes_step(_array const uint8_t *pat, _array const femu_rtdb_match_border_t *tab, uint8_t c, size_t matched)
  _requires(pat._length == tab._length && matched < pat._length)
  _requires(_forall(size_t j, j < matched ==> (tab[j].length <= j && tab[j].length == FEMU_RTDB_MATCH_BORDER(j))))
  _ensures(return <= matched + 1 && return <= pat._length)
  _ensures(return == FEMU_RTDB_MATCH_ADVANCE(matched))
  _ensures(return > 0 ==> pat[return - 1] == c)
{
  size_t k = matched;
  while (k > 0U && pat[k] != c)
    _invariant(k <= matched && matched < pat._length && pat._length == tab._length)
    _invariant(_forall(size_t j, j < matched ==> (tab[j].length <= j && tab[j].length == FEMU_RTDB_MATCH_BORDER(j))))
    _invariant(FEMU_RTDB_MATCH_ADVANCE(k) == FEMU_RTDB_MATCH_ADVANCE(matched))
    _decreases(k)
  {
    k = (size_t)tab[k - 1U].length;
  }
  return pat[k] == c ? k + 1U : 0U;
}

/* Each table entry is exactly the failure link for that prefix of the pattern. */
static inline void femu_rtdb_match_bytes_table(_array const uint8_t *pat, size_t len, _array femu_rtdb_match_border_t *tab)
  _requires(pat._length == len && tab._length == len && len > 0)
  _ensures(tab._length == len && tab[0].length == 0)
  _ensures(_forall(size_t j, j < len ==> (tab[j].length <= j && tab[j].length == FEMU_RTDB_MATCH_BORDER(j))))
{
  tab[0].length = 0U;
  size_t i = 1U;
  while (i < len)
    _invariant(1 <= i && i <= len && pat._length == len && tab._length == len && tab[0].length == 0)
    _invariant(_forall(size_t j, j < i ==> (tab[j].length <= j && tab[j].length == FEMU_RTDB_MATCH_BORDER(j))))
    _decreases(len - i)
  {
    size_t prior = (size_t)tab[i - 1U].length;
    uint8_t c = pat[i];
    size_t k = femu_rtdb_match_bytes_step(pat, tab, c, prior);
    tab[i].length = (uint64_t)k;
    i++;
  }
}

/* An empty pattern starts at zero. For a nonempty pattern return the first accepting offset or n on a miss. */
static inline size_t search_bytes(_array const uint8_t *src, size_t n, _array const uint8_t *pat, size_t len, _array const femu_rtdb_match_border_t *tab)
  _requires(src._length == n && pat._length == len && tab._length == len)
  _requires(_forall(size_t j, j < len ==> (tab[j].length <= j && tab[j].length == FEMU_RTDB_MATCH_BORDER(j))))
  _ensures(return == (len == 0 ? 0 : (_specint)_inline_pulse(RtdbRulesMatch.first (reveal val_src) (reveal val_pat) 0 0)))
  _ensures(return <= n && (return < n ==> len <= n - return))
{
  if (len == 0U) return 0U;
  size_t matched = 0U;
  size_t i = 0U;
  while (i < n)
    _invariant(src._length == n && pat._length == len && tab._length == len && len > 0)
    _invariant(i <= n && matched < len && matched <= i)
    _invariant(_forall(size_t j, j < len ==> (tab[j].length <= j && tab[j].length == FEMU_RTDB_MATCH_BORDER(j))))
    _invariant(FEMU_RTDB_MATCH_FIRST(i, matched) == (_specint)_inline_pulse(RtdbRulesMatch.first (reveal val_src) (reveal val_pat) 0 0))
    _decreases(n - i)
  {
    uint8_t c = src[i];
    matched = femu_rtdb_match_bytes_step(pat, tab, c, matched);
    i++;
    if (matched == len) return i - len;
  }
  return n;
}

/* Follow the already-built portion of the failure links, then take at most one new symbol. */
static inline size_t femu_rtdb_match_units_step(_array const uint16_t *pat, _array const femu_rtdb_match_border_t *tab, uint16_t c, size_t matched)
  _requires(pat._length == tab._length && matched < pat._length)
  _requires(_forall(size_t j, j < matched ==> (tab[j].length <= j && tab[j].length == FEMU_RTDB_MATCH_BORDER(j))))
  _ensures(return <= matched + 1 && return <= pat._length)
  _ensures(return == FEMU_RTDB_MATCH_ADVANCE(matched))
  _ensures(return > 0 ==> pat[return - 1] == c)
{
  size_t k = matched;
  while (k > 0U && pat[k] != c)
    _invariant(k <= matched && matched < pat._length && pat._length == tab._length)
    _invariant(_forall(size_t j, j < matched ==> (tab[j].length <= j && tab[j].length == FEMU_RTDB_MATCH_BORDER(j))))
    _invariant(FEMU_RTDB_MATCH_ADVANCE(k) == FEMU_RTDB_MATCH_ADVANCE(matched))
    _decreases(k)
  {
    k = (size_t)tab[k - 1U].length;
  }
  return pat[k] == c ? k + 1U : 0U;
}

/* Each table entry is exactly the failure link for that prefix of the pattern. */
static inline void femu_rtdb_match_units_table(_array const uint16_t *pat, size_t len, _array femu_rtdb_match_border_t *tab)
  _requires(pat._length == len && tab._length == len && len > 0)
  _ensures(tab._length == len && tab[0].length == 0)
  _ensures(_forall(size_t j, j < len ==> (tab[j].length <= j && tab[j].length == FEMU_RTDB_MATCH_BORDER(j))))
{
  tab[0].length = 0U;
  size_t i = 1U;
  while (i < len)
    _invariant(1 <= i && i <= len && pat._length == len && tab._length == len && tab[0].length == 0)
    _invariant(_forall(size_t j, j < i ==> (tab[j].length <= j && tab[j].length == FEMU_RTDB_MATCH_BORDER(j))))
    _decreases(len - i)
  {
    size_t prior = (size_t)tab[i - 1U].length;
    uint16_t c = pat[i];
    size_t k = femu_rtdb_match_units_step(pat, tab, c, prior);
    tab[i].length = (uint64_t)k;
    i++;
  }
}

/* An empty pattern starts at zero. For a nonempty pattern return the first accepting offset or n on a miss. */
static inline size_t search_units(_array const uint16_t *src, size_t n, _array const uint16_t *pat, size_t len, _array const femu_rtdb_match_border_t *tab)
  _requires(src._length == n && pat._length == len && tab._length == len)
  _requires(_forall(size_t j, j < len ==> (tab[j].length <= j && tab[j].length == FEMU_RTDB_MATCH_BORDER(j))))
  _ensures(return == (len == 0 ? 0 : (_specint)_inline_pulse(RtdbRulesMatch.first (reveal val_src) (reveal val_pat) 0 0)))
  _ensures(return <= n && (return < n ==> len <= n - return))
{
  if (len == 0U) return 0U;
  size_t matched = 0U;
  size_t i = 0U;
  while (i < n)
    _invariant(src._length == n && pat._length == len && tab._length == len && len > 0)
    _invariant(i <= n && matched < len && matched <= i)
    _invariant(_forall(size_t j, j < len ==> (tab[j].length <= j && tab[j].length == FEMU_RTDB_MATCH_BORDER(j))))
    _invariant(FEMU_RTDB_MATCH_FIRST(i, matched) == (_specint)_inline_pulse(RtdbRulesMatch.first (reveal val_src) (reveal val_pat) 0 0))
    _decreases(n - i)
  {
    uint16_t c = src[i];
    matched = femu_rtdb_match_units_step(pat, tab, c, matched);
    i++;
    if (matched == len) return i - len;
  }
  return n;
}

#endif
