#ifndef FEMU_FS_ADMIN_IDS_H
#define FEMU_FS_ADMIN_IDS_H
#include <stddef.h>
#include <stdint.h>
#include "pal.h"
#include "femu_fs_admin_scalar.h"
#include "femu_fs_scalar.h"
#include "femu_svc_text_out.h"

/* PAL group: femu_fs_admin_uid */

_include_pulse(FemuFsAdminIds,
  let advance (seed: FStar.UInt64.t) : FStar.UInt64.t = FStar.UInt64.add_mod seed 11400714819323198485uL

  let high (seed: FStar.UInt64.t) : nat =
    let n = FStar.UInt64.v (FemuFsScalar.mix (advance seed)) in
    n / 65536 * 65536 + 16384 + n % 4096

  let low (seed: FStar.UInt64.t) : nat =
    let n = FStar.UInt64.v (FemuFsScalar.mix (advance (advance seed))) in
    n % 4611686018427387904 + 9223372036854775808

  let rec rest (word k: nat) : Tot nat (decreases k) =
    if k = 0 then word else rest word (k - 1) / 16

  let step (word k: nat) : Lemma (ensures rest word (k + 1) == rest word k / 16) = ()

  let hex (word k: nat) : nat =
    let d = rest word k % 16 in
    if d < 10 then 48 + d else 87 + d

  let index (seed: FStar.UInt64.t) : nat =
    let n = FStar.UInt64.v (FemuFsScalar.mix seed) in
    (n / 1125899906842624) % 64 * 1125899906842624 + 562949953421312 + n % 562949953421312

  let nibble_u8 (w: FStar.UInt64.t) : Lemma
    (ensures (
      let d = FStar.Int.Cast.uint64_to_uint8 (FStar.UInt64.rem w 16uL) in
      FStar.UInt8.v d == FStar.UInt64.v w % 16 /\ FStar.UInt8.v d < 16)) = ()

  let rem128_u32 (n: FStar.UInt64.t) : Lemma
    (ensures (
      let v = FStar.Int.Cast.uint64_to_uint32 (FStar.UInt64.rem n 128uL) in
      FStar.UInt32.v v == (FStar.UInt64.v n / 1) % 128 /\ FStar.UInt32.v v < 128)) = ()

  let div_rem128_u32 (n: FStar.UInt64.t) (scale: FStar.UInt64.t{FStar.UInt64.v scale > 0}) : Lemma
    (ensures (
      let v = FStar.Int.Cast.uint64_to_uint32 (FStar.UInt64.rem (FStar.UInt64.div n scale) 128uL) in
      FStar.UInt32.v v == (FStar.UInt64.v n / FStar.UInt64.v scale) % 128 /\ FStar.UInt32.v v < 128)) = ()

  let top_u32 (n: FStar.UInt64.t) : Lemma
    (requires FStar.UInt64.v n < 72057594037927936)
    (ensures (
      let v = FStar.Int.Cast.uint64_to_uint32 (FStar.UInt64.div n 562949953421312uL) in
      FStar.UInt32.v v == FStar.UInt64.v n / 562949953421312 /\ FStar.UInt32.v v < 128)) = ()

  let check_high (seed s1: FStar.UInt64.t) (m h: nat) : Lemma
    (requires FStar.UInt64.v s1 == (FStar.UInt64.v seed + 11400714819323198485) % 18446744073709551616
              /\ m == FStar.UInt64.v (FemuFsScalar.mix s1)
              /\ h / 65536 == m / 65536 /\ h % 4096 == m % 4096 /\ h / 4096 % 16 == 4)
    (ensures h == high seed) = ()

  let check_low (seed s1 s2: FStar.UInt64.t) (m l: nat) : Lemma
    (requires FStar.UInt64.v s1 == (FStar.UInt64.v seed + 11400714819323198485) % 18446744073709551616
              /\ FStar.UInt64.v s2 == (FStar.UInt64.v s1 + 11400714819323198485) % 18446744073709551616
              /\ m == FStar.UInt64.v (FemuFsScalar.mix s2)
              /\ l % 4611686018427387904 == m % 4611686018427387904 /\ l / 4611686018427387904 == 2)
    (ensures l == low seed /\ FStar.UInt64.v s2 == (FStar.UInt64.v seed + 22801429638646396970) % 18446744073709551616) = ()

  let check_index (seed st: FStar.UInt64.t) (m n: nat) : Lemma
    (requires FStar.UInt64.v st == FStar.UInt64.v seed
              /\ m == FStar.UInt64.v (FemuFsScalar.mix st)
              /\ n % 562949953421312 == m % 562949953421312
              /\ n / 1125899906842624 == m / 1125899906842624 % 64
              /\ n / 562949953421312 % 2 == 1)
    (ensures n == index seed /\ 562949953421312 <= n /\ n < 72057594037927936) = ()
)

#define FEMU_FS_UID_HIGH ((_specint)_inline_pulse(FemuFsAdminIds.high $(_old(*seed))))
#define FEMU_FS_UID_LOW ((_specint)_inline_pulse(FemuFsAdminIds.low $(_old(*seed))))
#define FEMU_FS_UID_REST(w, k) ((_specint)_inline_pulse(FemuFsAdminIds.rest $((_specint)(w)) $((_specint)(k))))
#define FEMU_FS_UID_HEX(w, k) ((_specint)_inline_pulse(FemuFsAdminIds.hex $((_specint)(w)) $((_specint)(k))))
#define FEMU_FS_UID_LEFT(k) (((k) < 4 ? 17 : (k) < 8 ? 16 : 15) - (k))
#define FEMU_FS_UID_RIGHT(k) (((k) < 12 ? 35 : 34) - (k))

/* Format both SplitMix64 draws from right to left, skipping the four UUID separators. */
static inline void fsa_next_uid(uint64_t *seed, _array uint8_t *out)
  _requires(out._length >= 37)
  _ensures(out._length == _old(out._length))
  _ensures((_specint)*seed == ((_specint)_old(*seed) + 22801429638646396970) % 18446744073709551616)
  _ensures(out[8] == 45 && out[13] == 45 && out[18] == 45 && out[23] == 45 && out[36] == 0)
  _ensures(_forall(size_t k, k < 16 ==> (_specint)out[FEMU_FS_UID_LEFT(k)] == FEMU_FS_UID_HEX(FEMU_FS_UID_HIGH, k)))
  _ensures(_forall(size_t k, k < 16 ==> (_specint)out[FEMU_FS_UID_RIGHT(k)] == FEMU_FS_UID_HEX(FEMU_FS_UID_LOW, k)))
  _ensures(_forall(size_t k, (36 < k && k < out._length) ==> out[k] == _old(out[k])))
{
  uint64_t m1 = femu_fs_splitmix64(seed);
  uint64_t s1 = *seed;
  uint64_t high = femu_fs_uuid_high(m1);
  _ghost_stmt(FemuFsAdminIds.check_high (reveal val_seed) $(s1) (UInt64.v $(m1)) (UInt64.v $(high)));
  uint64_t m2 = femu_fs_splitmix64(seed);
  uint64_t s2 = *seed;
  uint64_t low = femu_fs_uuid_low(m2);
  _ghost_stmt(FemuFsAdminIds.check_low (reveal val_seed) $(s1) $(s2) (UInt64.v $(m2)) (UInt64.v $(low)));
  (void)s1;
  (void)s2;
  out[8] = 45U;
  out[13] = 45U;
  out[18] = 45U;
  out[23] = 45U;
  out[36] = 0U;
  size_t i = 0U;
  while (i < 16U)
    _invariant(i <= 16 && out._length >= 37 && out._length == _old(out._length))
    _invariant((_specint)*seed == ((_specint)_old(*seed) + 22801429638646396970) % 18446744073709551616)
    _invariant((_specint)high == FEMU_FS_UID_REST(FEMU_FS_UID_HIGH, i) && (_specint)low == FEMU_FS_UID_REST(FEMU_FS_UID_LOW, i))
    _invariant(out[8] == 45 && out[13] == 45 && out[18] == 45 && out[23] == 45 && out[36] == 0)
    _invariant(_forall(size_t k, k < i ==> (_specint)out[FEMU_FS_UID_LEFT(k)] == FEMU_FS_UID_HEX(FEMU_FS_UID_HIGH, k)))
    _invariant(_forall(size_t k, k < i ==> (_specint)out[FEMU_FS_UID_RIGHT(k)] == FEMU_FS_UID_HEX(FEMU_FS_UID_LOW, k)))
    _invariant(_forall(size_t k, (36 < k && k < out._length) ==> out[k] == _old(out[k])))
    _decreases(16 - i)
  {
    size_t left = (i < 4U ? 17U : i < 8U ? 16U : 15U) - i;
    size_t right = (i < 12U ? 35U : 34U) - i;
    _ghost_stmt(FemuFsAdminIds.nibble_u8 $(high));
    _ghost_stmt(FemuFsAdminIds.nibble_u8 $(low));
    out[left] = femu_svc_hex_char((uint8_t)(high % 16U));
    out[right] = femu_svc_hex_char((uint8_t)(low % 16U));
    _ghost_stmt(FemuFsAdminIds.step (FemuFsAdminIds.high (reveal val_seed)) (SizeT.v $(i)));
    _ghost_stmt(FemuFsAdminIds.step (FemuFsAdminIds.low (reveal val_seed)) (SizeT.v $(i)));
    high /= 16U;
    low /= 16U;
    i++;
  }
}

/* PAL group: femu_fs_admin_index_id */

#define FEMU_FS_INDEX_VALUE ((_specint)_inline_pulse(FemuFsAdminIds.index $(seed)))
#define FEMU_FS_INDEX_MORE(scale) (128 + (FEMU_FS_INDEX_VALUE / (scale)) % 128)
#define FEMU_FS_INDEX_TRIPLE(at, a, b, c) \
  ((_specint)out[at] == FEMU_SVC_URL_CHAR(FEMU_SVC_PICK(0, a, b)) && \
   (_specint)out[(at) + 1] == FEMU_SVC_URL_CHAR(FEMU_SVC_PICK(1, a, b)) && \
   (_specint)out[(at) + 2] == FEMU_SVC_URL_CHAR(FEMU_SVC_PICK(2, b, c)) && \
   (_specint)out[(at) + 3] == FEMU_SVC_URL_CHAR(FEMU_SVC_PICK(3, c, 0)))

/* The framed varint always occupies three complete base64url groups, with no padding. */
static inline void fsa_encode_index_id(uint64_t seed, _array uint8_t *out)
  _requires(out._length >= 13)
  _ensures(out._length == _old(out._length) && out[12] == 0)
  _ensures(FEMU_FS_INDEX_TRIPLE(0, 8, FEMU_FS_INDEX_MORE(1), FEMU_FS_INDEX_MORE(128)))
  _ensures(FEMU_FS_INDEX_TRIPLE(4, FEMU_FS_INDEX_MORE(16384), FEMU_FS_INDEX_MORE(2097152), FEMU_FS_INDEX_MORE(268435456)))
  _ensures(FEMU_FS_INDEX_TRIPLE(8, FEMU_FS_INDEX_MORE(34359738368), FEMU_FS_INDEX_MORE(4398046511104), FEMU_FS_INDEX_VALUE / 562949953421312))
  _ensures(_forall(size_t k, (12 < k && k < out._length) ==> out[k] == _old(out[k])))
{
  uint64_t state = seed - FEMU_FS_SPLITMIX_GAMMA;
  uint64_t mixed = femu_fs_splitmix64(&state);
  uint64_t n = femu_fs_index_number(mixed);
  _ghost_stmt(FemuFsAdminIds.check_index $(seed) $(state) (UInt64.v $(mixed)) (UInt64.v $(n)));
  _ghost_stmt(FemuFsAdminIds.rem128_u32 $(n));
  _ghost_stmt(FemuFsAdminIds.div_rem128_u32 $(n) 128uL);
  uint32_t a = 8U;
  uint32_t b = 128U + (uint32_t)(n % 128U);
  uint32_t c = 128U + (uint32_t)((n / 128U) % 128U);
  _assert((_specint)a == 8 && (_specint)b == FEMU_FS_INDEX_MORE(1) && (_specint)c == FEMU_FS_INDEX_MORE(128));
  out[0] = femu_svc_url_char(femu_svc_sextet(0U, a, b));
  out[1] = femu_svc_url_char(femu_svc_sextet(1U, a, b));
  out[2] = femu_svc_url_char(femu_svc_sextet(2U, b, c));
  out[3] = femu_svc_url_char(femu_svc_sextet(3U, c, 0U));
  _assert(FEMU_FS_INDEX_TRIPLE(0, 8, FEMU_FS_INDEX_MORE(1), FEMU_FS_INDEX_MORE(128)));
  _assert(_forall(size_t k, (12 < k && k < out._length) ==> out[k] == _old(out[k])));
  _ghost_stmt(FemuFsAdminIds.div_rem128_u32 $(n) 16384uL);
  _ghost_stmt(FemuFsAdminIds.div_rem128_u32 $(n) 2097152uL);
  _ghost_stmt(FemuFsAdminIds.div_rem128_u32 $(n) 268435456uL);
  a = 128U + (uint32_t)((n / 16384U) % 128U);
  b = 128U + (uint32_t)((n / 2097152U) % 128U);
  c = 128U + (uint32_t)((n / 268435456U) % 128U);
  _assert((_specint)a == FEMU_FS_INDEX_MORE(16384) && (_specint)b == FEMU_FS_INDEX_MORE(2097152) && (_specint)c == FEMU_FS_INDEX_MORE(268435456));
  out[4] = femu_svc_url_char(femu_svc_sextet(0U, a, b));
  out[5] = femu_svc_url_char(femu_svc_sextet(1U, a, b));
  out[6] = femu_svc_url_char(femu_svc_sextet(2U, b, c));
  out[7] = femu_svc_url_char(femu_svc_sextet(3U, c, 0U));
  _assert(FEMU_FS_INDEX_TRIPLE(4, FEMU_FS_INDEX_MORE(16384), FEMU_FS_INDEX_MORE(2097152), FEMU_FS_INDEX_MORE(268435456)));
  _assert(_forall(size_t k, (12 < k && k < out._length) ==> out[k] == _old(out[k])));
  _ghost_stmt(FemuFsAdminIds.div_rem128_u32 $(n) 34359738368uL);
  _ghost_stmt(FemuFsAdminIds.div_rem128_u32 $(n) 4398046511104uL);
  _ghost_stmt(FemuFsAdminIds.top_u32 $(n));
  a = 128U + (uint32_t)((n / 34359738368ULL) % 128U);
  b = 128U + (uint32_t)((n / 4398046511104ULL) % 128U);
  c = (uint32_t)(n / 562949953421312ULL);
  _assert((_specint)a == FEMU_FS_INDEX_MORE(34359738368) && (_specint)b == FEMU_FS_INDEX_MORE(4398046511104) && (_specint)c == FEMU_FS_INDEX_VALUE / 562949953421312);
  out[8] = femu_svc_url_char(femu_svc_sextet(0U, a, b));
  out[9] = femu_svc_url_char(femu_svc_sextet(1U, a, b));
  out[10] = femu_svc_url_char(femu_svc_sextet(2U, b, c));
  out[11] = femu_svc_url_char(femu_svc_sextet(3U, c, 0U));
  _assert(FEMU_FS_INDEX_TRIPLE(8, FEMU_FS_INDEX_MORE(34359738368), FEMU_FS_INDEX_MORE(4398046511104), FEMU_FS_INDEX_VALUE / 562949953421312));
  out[12] = 0U;
}

/* PAL group: femu_fs_admin_digest */

/* Append the next encoded digest, truncating only the final chunk. Every call advances the output cursor. */
static inline size_t femu_fs_admin_digest_chunk(_array uint8_t *out, size_t limit, size_t pos, _array const uint8_t *text, size_t n)
  _requires(pos < limit && limit <= out._length && n > 0 && n <= text._length)
  _ensures(return > pos && return <= limit && out._length == _old(out._length))
  _ensures((_specint)return == ((_specint)pos + (_specint)n < (_specint)limit ? (_specint)pos + (_specint)n : (_specint)limit))
  _ensures(_forall(size_t j, (pos <= j && j < return) ==> out[j] == text[j - pos]))
  _ensures(_forall(size_t j, ((j < pos || j >= return) && j < out._length) ==> out[j] == _old(out[j])))
{
  size_t i = pos;
  while (i < limit && i - pos < n)
    _invariant(pos <= i && i <= limit && limit <= out._length && out._length == _old(out._length))
    _invariant(i - pos <= n && n <= text._length)
    _invariant(_forall(size_t j, (pos <= j && j < i) ==> out[j] == text[j - pos]))
    _invariant(_forall(size_t j, ((j < pos || j >= i) && j < out._length) ==> out[j] == _old(out[j])))
    _decreases(limit - i)
  {
    out[i] = text[i - pos];
    i++;
  }
  return i;
}

#endif
