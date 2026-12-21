#ifndef FEMU_FS_LISTING_HASH_H
#define FEMU_FS_LISTING_HASH_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* The identity of a listing depends on the exact order and width of the input bytes. The database generation uses little endian and a field separator. Partition versions use big endian and no separator. */
_include_pulse(FsListingHash,
  let step (h b: FStar.UInt64.t) =
    Pulse.Lib.C.UInt64.mul_wrap (FStar.UInt64.logxor h b) 1099511628211UL

  let rec bytes (seed: FStar.UInt64.t) (s: Seq.seq FStar.UInt8.t) (n: nat)
      : Tot FStar.UInt64.t (decreases n) =
    if n = 0 || n > Seq.length s then seed
    else step (bytes seed s (n - 1)) (FStar.Int.Cast.uint8_to_uint64 (Seq.index s (n - 1)))

  let rec word (seed value: FStar.UInt64.t) (little: nat) (n: nat)
      : Tot FStar.UInt64.t (decreases n) =
    if n = 0 || n > 8 then seed
    else let shift = FStar.UInt32.uint_to_t (if little = 1 then 8 * (n - 1) else 8 * (8 - n)) in
         step (word seed value little (n - 1)) (FStar.UInt64.logand (FStar.UInt64.shift_right value shift) 255UL)
);

static inline uint64_t femu_fs_fnv_step(uint64_t state, uint64_t byte)
  _ensures((_Bool)_inline_pulse($(return) == FsListingHash.step $(state) $(byte)))
{
  return (state ^ byte) * 0x00000100000001B3ULL;
}

static inline uint64_t femu_fs_fnv_bytes(uint64_t seed, _array const uint8_t *data, size_t n)
  _requires(n <= data._length)
  _ensures((_Bool)_inline_pulse($(return) == FsListingHash.bytes $(seed) (reveal val_data) (SizeT.v $(n))))
{
  uint64_t h = seed;
  size_t i = 0U;
  while (i < n)
    _invariant(i <= n && n <= data._length)
    _invariant((_Bool)_inline_pulse($(h) == FsListingHash.bytes $(seed) (reveal val_data) (SizeT.v $(i))))
    _decreases(n - i)
  {
    h = femu_fs_fnv_step(h, (uint64_t)data[i]);
    i++;
  }
  return h;
}

static inline uint64_t femu_fs_fnv_word(uint64_t seed, uint64_t value, bool little)
  _ensures((_Bool)_inline_pulse($(return) == FsListingHash.word $(seed) $(value) (if $(little) then 1 else 0) 8))
{
  uint64_t h = seed;
  uint32_t i = 0U;
  while (i < 8U)
    _invariant(i <= 8)
    _invariant((_Bool)_inline_pulse($(h) == FsListingHash.word $(seed) $(value) (if $(little) then 1 else 0) (UInt32.v $(i))))
    _decreases(8 - i)
  {
    uint32_t shift = little ? 8U * i : 8U * (7U - i);
    h = femu_fs_fnv_step(h, (value >> shift) & 255ULL);
    i++;
  }
  _assert(i == 8U);
  return h;
}

/* One listing field always contributes a separator, including when the field is empty. */
static inline uint64_t fs_fnv1a(uint64_t seed, _nullable _array const uint8_t *data, size_t n)
  _requires(data == NULL ==> n == 0)
  _requires(data != NULL ==> n <= data._length)
  _ensures(data == NULL ==> (_Bool)_inline_pulse($(return) == FsListingHash.step $(seed) 124UL))
  _ensures(data != NULL ==> (_Bool)_inline_pulse($(return) ==
           FsListingHash.step (FsListingHash.bytes $(seed) (reveal val_data) (SizeT.v $(n))) 124UL))
{
  if (data == NULL) return femu_fs_fnv_step(seed, 0x7CU);
  return femu_fs_fnv_step(femu_fs_fnv_bytes(seed, data, n), 0x7CU);
}

/* The generation is resolved in the service before folding it into the identity, least significant byte first. */
static inline uint64_t fs_fnv1a_session(uint64_t seed, uint64_t generation)
  _ensures((_Bool)_inline_pulse($(return) ==
           FsListingHash.step (FsListingHash.word $(seed) $(generation) 1 8) 124UL))
{
  return femu_fs_fnv_step(femu_fs_fnv_word(seed, generation, true), 0x7CU);
}

/* Partition sampling and priority use a salt directly followed by the relative path, with no separator. */
static inline uint64_t fs_partition_key_hash(_array const uint8_t *salt, size_t width,
                                             _nullable _array const uint8_t *path, size_t n)
  _requires(width <= salt._length)
  _requires(path == NULL ==> n == 0)
  _requires(path != NULL ==> n <= path._length)
  _ensures(path == NULL ==> (_Bool)_inline_pulse($(return) ==
           FsListingHash.bytes 14695981039346656037UL (reveal val_salt) (SizeT.v $(width))))
  _ensures(path != NULL ==> (_Bool)_inline_pulse($(return) ==
           FsListingHash.bytes (FsListingHash.bytes 14695981039346656037UL (reveal val_salt) (SizeT.v $(width)))
                               (reveal val_path) (SizeT.v $(n))))
{
  uint64_t h = femu_fs_fnv_bytes(0xCBF29CE484222325ULL, salt, width);
  if (path == NULL) return h;
  return femu_fs_fnv_bytes(h, path, n);
}

#endif
