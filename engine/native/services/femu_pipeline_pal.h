#ifndef FEMU_PIPELINE_PAL_H
#define FEMU_PIPELINE_PAL_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* Ordered comparisons reject NaN at both bounds. */
#ifndef C2PULSE
static inline bool femu_pipeline_percent_valid(double value) {
  return value >= 0.0 && value <= 1.0;
}
#endif

/* Number of days since the chosen first weekday. Sunday is 1. */
static inline uint32_t femu_pipeline_week_offset(uint32_t weekday, uint32_t start)
  _requires(weekday >= 1U && weekday <= 7U && start >= 1U && start <= 7U)
  _ensures(return < 7U)
  _ensures(weekday >= start ==> return == weekday - start)
  _ensures(weekday < start ==> return == weekday + 7U - start)
{
  return weekday >= start ? weekday - start : weekday + 7U - start;
}

/* Cardinality admission before allocating concatenated or expanded rows. */
static inline bool femu_pipeline_rows_fit(uint64_t held, uint64_t extra, uint64_t capacity)
  _ensures(return == (held <= capacity && extra <= capacity - held))
{
  return held <= capacity && extra <= capacity - held;
}

/* Clamp each relative limit or offset to the part of the input that remains. */
static inline uint64_t femu_pipeline_boundary(uint64_t start, uint64_t end, uint64_t amount)
  _requires(start <= end)
  _ensures(start <= return && return <= end)
  _ensures(amount <= end - start ==> return == start + amount)
  _ensures(amount > end - start ==> return == end)
{
  return amount > end - start ? end : start + amount;
}

_include_pulse(FemuPipelineReference,
  let slash (b: FStar.UInt8.t) : nat = if FStar.UInt8.v b = 47 then 1 else 0
  let rec count (s: Seq.seq FStar.UInt8.t) (i: nat) : Tot nat (decreases i) =
    if i = 0 || i > Seq.length s then 0 else count s (i - 1) + slash (Seq.index s (i - 1))
  let rec clear (s: Seq.seq FStar.UInt8.t) (i: nat) : Tot nat (decreases i) =
    if i < 2 || i > Seq.length s then 0 else
    if slash (Seq.index s (i - 1)) = 0 || slash (Seq.index s (i - 2)) = 0 then clear s (i - 1) else 1
  let extend (s: Seq.seq FStar.UInt8.t) (i: nat)
    : Lemma (requires i < Seq.length s /\ clear s i == 0
                       /\ (i == 0 \/ slash (Seq.index s i) == 0 \/ slash (Seq.index s (i - 1)) == 0))
            (ensures clear s (i + 1) == 0) = ()
  let step (s: Seq.seq FStar.UInt8.t) (i: nat)
    : Lemma (requires i < Seq.length s) (ensures count s (i + 1) == count s i + slash (Seq.index s i)) = ()
)

/* Count separators up to the first empty interior segment. */
static inline size_t femu_pipeline_reference_scan(_array const uint8_t *path, size_t len, _out size_t *slashes)
  _requires(path._length == len)
  _ensures(return <= len && *slashes <= return)
  _ensures((_specint)_inline_pulse(FemuPipelineReference.clear (reveal val_path) $((_specint)return)) == 0)
  _ensures((_specint)*slashes == (_specint)_inline_pulse(FemuPipelineReference.count (reveal val_path) $((_specint)return)))
  _ensures(return < len ==> return > 0U && path[return - 1U] == 47U && path[return] == 47U)
{
  size_t pos = 0U;
  size_t count = 0U;
  *slashes = 0U;
  while (pos < len)
    _invariant(pos <= len && count <= pos)
    _invariant((_specint)_inline_pulse(FemuPipelineReference.clear (reveal val_path) $((_specint)pos)) == 0)
    _invariant((_specint)count == (_specint)_inline_pulse(FemuPipelineReference.count (reveal val_path) $((_specint)pos)))
    _decreases(len - pos)
  {
    _ghost_stmt(FemuPipelineReference.step (reveal val_path) (SizeT.v $(pos)));
    if (pos > 0U && path[pos - 1U] == 47U && path[pos] == 47U) {
      *slashes = count;
      return pos;
    }
    _ghost_stmt(FemuPipelineReference.extend (reveal val_path) (SizeT.v $(pos)));
    if (path[pos] == 47U) count++;
    pos++;
  }
  *slashes = count;
  return len;
}

/* Start of the final path segment, or zero when there is no slash. */
static inline size_t femu_pipeline_last_segment(_array const uint8_t *path, size_t len)
  _requires(path._length == len)
  _ensures(return <= len)
  _ensures(return > 0U ==> path[return - 1U] == 47U)
{
  size_t pos = 0U;
  size_t last = 0U;
  while (pos < len)
    _invariant(pos <= len && last <= pos)
    _invariant(last > 0U ==> path[last - 1U] == 47U)
  {
    if (path[pos] == 47U) last = pos + 1U;
    pos++;
  }
  return last;
}

/* A plain ASCII name used by strict request-shape matching. */
static inline bool femu_pipeline_plain_name(_array const uint8_t *name, size_t len)
  _requires(name._length == len)
  _ensures(len == 0U ==> !return)
{
  if (len == 0U || len > 100U) return false;
  if (len >= 4U && name[0] == 95U && name[1] == 95U && name[len - 1U] == 95U && name[len - 2U] == 95U) return false;
  for (size_t i = 0U; i < len; i++)
    _invariant(i <= len)
  {
    uint8_t c = name[i];
    bool letter = (c >= 65U && c <= 90U) || (c >= 97U && c <= 122U) || c == 95U;
    if (!letter && (i == 0U || c < 48U || c > 57U)) return false;
  }
  return true;
}

/* Saturating unsigned addition for batch weights. */
static inline uint64_t femu_pipeline_sat_add(uint64_t a, uint64_t b)
  _ensures((a <= 18446744073709551615ULL - b ==> return == a + b) &&
           (a > 18446744073709551615ULL - b ==> return == 18446744073709551615ULL))
{
  return a > UINT64_MAX - b ? UINT64_MAX : a + b; // tmt:ignore[comparison-boundary] Equality produces UINT64_MAX on both branches.
}

/* Whether a nonempty response must close before adding a document. */
static inline bool femu_pipeline_batch_cut(uint64_t bytes, uint64_t weight, bool held)
  _ensures(return == (held && (bytes > 1048560U || weight > 1048560U - bytes)))
{
  return held && (bytes > 1048560U || weight > 1048560U - bytes);
}

#endif
