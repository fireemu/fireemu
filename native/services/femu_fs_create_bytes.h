#ifndef FEMU_FS_CREATE_BYTES_H
#define FEMU_FS_CREATE_BYTES_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

_include_pulse(FemuFsB64,
  let digit (b: nat) : nat =
    if (b >= 65 && b <= 90) || (b >= 97 && b <= 122) || (b >= 48 && b <= 57) || b = 43 || b = 45 || b = 47 || b = 95
    then 1 else 0

  let step (st: nat) (b: nat) : nat =
    if st = 6 || b = 10 || b = 13 then st
    else if b = 61 then (if st = 2 then 4 else if st = 3 || st = 4 then 5 else 6)
    else if st <= 3 && digit b = 1 then (st + 1) % 4
    else 6

  let rec run (s: Seq.seq FStar.UInt8.t) (k: nat) : Tot nat (decreases k) =
    if k = 0 || k > Seq.length s then 0 else step (run s (k - 1)) (FStar.UInt8.v (Seq.index s (k - 1)))

  let rec absorb (s: Seq.seq FStar.UInt8.t) (k m: nat)
    : Lemma (requires run s k = 6 /\ k <= m /\ m <= Seq.length s) (ensures run s m = 6) (decreases m - k) =
    if k = m then () else absorb s (k + 1) m
)

#define FEMU_FS_B64_RUN(s, k) ((_specint)_inline_pulse(FemuFsB64.run (reveal val_##s) $((_specint)(k))))

/* States 0 through 3 count sextets modulo four. State 4 expects the second pad, 5
 * completes a padded quantum, and 6 rejects all remaining input. */
static inline uint32_t femu_fs_create_bytes_step(uint32_t state, uint8_t byte)
  _requires(state <= 6)
  _ensures(return <= 6)
  _ensures((_specint)return == (_specint)_inline_pulse(FemuFsB64.step (UInt32.v $(state)) (UInt8.v $(byte))))
  _ensures((state == 6 || byte == 10 || byte == 13) ==> return == state)
  _ensures((byte == 61 && state == 2) ==> return == 4)
  _ensures((byte == 61 && (state == 3 || state == 4)) ==> return == 5)
  _ensures((byte == 61 && (state == 0 || state == 1 || state == 5)) ==> return == 6)
  _ensures((state <= 3 && ((byte >= 65 && byte <= 90) || (byte >= 97 && byte <= 122) ||
                         (byte >= 48 && byte <= 57) || byte == 43 || byte == 45 || byte == 47 || byte == 95)) ==>
           return == (state + 1) % 4)
{
  if (state == 6U || byte == 10U || byte == 13U) return state;
  if (byte == 61U) {
    if (state == 2U) return 4U;
    if (state == 3U || state == 4U) return 5U;
    return 6U;
  }
  if (state <= 3U && ((byte >= 65U && byte <= 90U) || (byte >= 97U && byte <= 122U) ||
                     (byte >= 48U && byte <= 57U) || byte == 43U || byte == 45U || byte == 47U || byte == 95U))
    return (state + 1U) % 4U;
  return 6U;
}

/* Base64 text that the create path accepts: the states that end a quantum, or none read. */
static inline bool femu_fs_create_bytes_text(_array const uint8_t *text, size_t len)
  _requires(len <= text._length)
  _ensures(return == (FEMU_FS_B64_RUN(text, len) == 0 || FEMU_FS_B64_RUN(text, len) == 2 ||
                      FEMU_FS_B64_RUN(text, len) == 3 || FEMU_FS_B64_RUN(text, len) == 5))
{
  uint32_t state = 0U;
  size_t i = 0U;
  while (i < len)
    _invariant(i <= len && len <= text._length && state <= 5)
    _invariant((_specint)state == FEMU_FS_B64_RUN(text, i))
    _decreases(len - i)
  {
    state = femu_fs_create_bytes_step(state, text[i]);
    if (state == 6U) {
      _ghost_stmt(FemuFsB64.absorb (reveal val_text) (SizeT.v $(i) + 1) (SizeT.v $(len)));
      return false;
    }
    i++;
  }
  return state == 0U || state == 2U || state == 3U || state == 5U;
}


#endif
