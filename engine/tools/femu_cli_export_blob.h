#ifndef FEMU_CLI_EXPORT_BLOB_H
#define FEMU_CLI_EXPORT_BLOB_H

#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* The Storage export format uses two FNV-1a accumulators over the same byte stream. */
_include_pulse(FemuCliHubBlob,
  module U64 = FStar.UInt64
  module U32 = FStar.UInt32
  module Cast = FStar.Int.Cast

  let step (h: U64.t) (b: FStar.UInt8.t) : U64.t =
    U64.mul_mod (U64.logxor h (Cast.uint8_to_uint64 b)) 1099511628211uL

  let rec prefix (s: Seq.seq FStar.UInt8.t) (seed: U64.t) (n: nat)
    : Tot U64.t (decreases n) =
    if n = 0 || n > Seq.length s then seed
    else step (prefix s seed (n - 1)) (Seq.index s (n - 1))

  let next_byte (s: Seq.seq FStar.UInt8.t) (seed: U64.t) (k: nat)
    : Lemma (requires k < Seq.length s)
            (ensures prefix s seed (k + 1) == step (prefix s seed k) (Seq.index s k)) = ()

  let part (s: Seq.seq FStar.UInt8.t) (seed: U64.t) (n: nat) : U64.t =
    step (prefix s seed n) 0uy

  let octet (g: U64.t) (k: nat) : FStar.UInt8.t =
    if k < 8 then Cast.uint64_to_uint8 (U64.shift_right g (U32.uint_to_t (k * 8))) else 0uy

  let rec generation (seed g: U64.t) (n: nat)
    : Tot U64.t (decreases n) =
    if n = 0 || n > 8 then seed
    else step (generation seed g (n - 1)) (octet g (n - 1))

  let next_octet (seed g: U64.t) (k: nat)
    : Lemma (requires k < 8)
            (ensures generation seed g (k + 1) == step (generation seed g k) (octet g k)) = ()
)

static inline uint64_t hub_blob_step(uint64_t hash, uint8_t byte)
  _ensures((_Bool)_inline_pulse($(return) == FemuCliHubBlob.step $(hash) $(byte)))
{
  return (hash ^ byte) * UINT64_C(0x100000001b3);
}

/* Each name ends in a zero byte, even when the name is empty. */
static inline uint64_t hub_blob_part(uint64_t seed, _array const uint8_t *name, size_t len)
  _requires(len <= name._length)
  _ensures((_Bool)_inline_pulse($(return) == FemuCliHubBlob.part (reveal val_name) $(seed) (SizeT.v $(len))))
{
  uint64_t hash = seed;
  size_t i = 0;
  while (i < len)
    _invariant(i <= len && len <= name._length)
    _invariant((_Bool)_inline_pulse($(hash) == FemuCliHubBlob.prefix (reveal val_name) $(seed) (SizeT.v $(i))))
    _decreases(len - i)
  {
    _ghost_stmt(FemuCliHubBlob.next_byte (reveal val_name) $(seed) (SizeT.v $(i)));
    hash = hub_blob_step(hash, name[i]);
    ++i;
  }
  return hub_blob_step(hash, 0);
}

static inline uint64_t hub_blob_generation(uint64_t seed, uint64_t generation)
  _ensures((_Bool)_inline_pulse($(return) == FemuCliHubBlob.generation $(seed) $(generation) 8))
{
  uint64_t hash = seed;
  uint32_t i = 0;
  while (i < 8)
    _invariant(i <= 8)
    _invariant((_Bool)_inline_pulse($(hash) == FemuCliHubBlob.generation $(seed) $(generation) (UInt32.v $(i))))
    _decreases(8 - i)
  {
    _ghost_stmt(FemuCliHubBlob.next_octet $(seed) $(generation) (UInt32.v $(i)));
    hash = hub_blob_step(hash, (uint8_t)(generation >> (i * 8U)));
    ++i;
  }
  return hash;
}

static inline uint64_t hub_blob_value(uint64_t seed, _array const uint8_t *bucket, size_t bucket_len,
                                      _array const uint8_t *name, size_t name_len, uint64_t generation)
  _requires(bucket_len <= bucket._length && name_len <= name._length)
  _ensures((_Bool)_inline_pulse($(return) == FemuCliHubBlob.generation
      (FemuCliHubBlob.part (reveal val_name) (FemuCliHubBlob.part (reveal val_bucket) $(seed) (SizeT.v $(bucket_len)))
        (SizeT.v $(name_len))) $(generation) 8))
{
  uint64_t hash = hub_blob_part(seed, bucket, bucket_len);
  hash = hub_blob_part(hash, name, name_len);
  return hub_blob_generation(hash, generation);
}

#endif
