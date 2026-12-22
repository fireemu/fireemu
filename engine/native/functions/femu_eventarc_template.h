#ifndef FEMU_EVENTARC_TEMPLATE_H
#define FEMU_EVENTARC_TEMPLATE_H

#include "femu_eventarc_segments.h"

/* A processed prefix consists of literal bytes and non-overlapping placeholders. Each step consumes a placeholder when one starts at the cursor. */
_include_pulse(EaTemplate,
  let matches (s key: Seq.seq FStar.UInt8.t) (n m i: nat) : prop =
    n <= Seq.length s /\ m <= Seq.length key /\ i + m <= n
    /\ (forall (j: SizeT.t). SizeT.v j < m ==> Seq.index s (i + SizeT.v j) == Seq.index key (SizeT.v j))

  let rec counted (s key: Seq.seq FStar.UInt8.t) (n m i c: nat) : Tot prop (decreases i) =
    if i = 0 then c == 0
    else
      ((~ (matches s key n m (i - 1))) /\ counted s key n m (i - 1) c)
      \/ (if m = 0 || m > i || c = 0 then False
          else matches s key n m (i - m) /\ counted s key n m (i - m) (c - 1))
)

#define FEMU_EA_COUNTED(i, c) \
  ((_Bool)_inline_pulse(EaTemplate.counted (reveal val_s) (reveal val_key) (SizeT.v $(n)) (SizeT.v $(m)) (SizeT.v $(i)) (SizeT.v $(c))))

static inline size_t femu_ea_template_count(_array const uint8_t *s, size_t n, _array const uint8_t *key, size_t m)
  _requires(n <= s._length && m > 0 && m <= key._length)
  _ensures((_specint)return * (_specint)m <= n && FEMU_EA_COUNTED(n, return))
{
  size_t i = 0U, count = 0U;
  while (i < n)
    _invariant(i <= n && n <= s._length && m > 0 && m <= key._length)
    _invariant(count <= i && (_specint)count * (_specint)m <= i && FEMU_EA_COUNTED(i, count))
    _decreases(n - i)
  {
    if (femu_ea_match_at(s, n, i, key, m)) {
      i += m;
      count++;
    } else {
      i++;
    }
  }
  return count;
}

/* Copy the literal span up to the next placeholder, then the replacement if there is one. On success the entire span fits and end is the new output cursor. */
static inline bool femu_ea_template_piece(_array const uint8_t *s, size_t n, size_t i, _array const uint8_t *key, size_t m,
                                          size_t used, size_t cap, size_t replacement, _out size_t *at, _out size_t *end)
  _requires(i <= n && n <= s._length && m > 0 && m <= key._length && used <= cap)
  _ensures(i <= *at && *at <= n)
  _ensures(*at < n ==> (m <= n - *at && _forall(size_t j, j < m ==> s[*at + j] == key[j])))
  _ensures(_forall(size_t p, (i <= p && p < *at) ==> !(m <= n - p && _forall(size_t j, j < m ==> s[p + j] == key[j]))))
  _ensures(return == ((_specint)used + (_specint)*at - (_specint)i + (*at < n ? (_specint)replacement : 0) <= cap))
  _ensures(return ==> *end == (_specint)used + (_specint)*at - (_specint)i + (*at < n ? (_specint)replacement : 0))
  _ensures(used <= *end && *end <= cap && (!return ==> *end == used))
{
  *end = used;
  size_t p = femu_ea_find_text(s, n, i, key, m);
  *at = p;
  size_t raw = p - i;
  if (raw > cap - used) return false;
  size_t next = used + raw;
  if (p < n) {
    if (replacement > cap - next) return false;
    next += replacement;
  }
  *end = next;
  return true;
}

#endif
