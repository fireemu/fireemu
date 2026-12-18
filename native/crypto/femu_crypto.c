#include "femu_crypto.h"

#include <string.h>

static uint32_t md5_rotl32(uint32_t x, uint32_t n)
  _requires(n > 0 && n < 32)
  _ensures(return == ((x << n) | (x >> (32 - n))))
{
  return (x << n) | (x >> (32U - n));
}

static uint32_t sha1_rotl32(uint32_t x, uint32_t n)
  _requires(n > 0 && n < 32)
  _ensures(return == ((x << n) | (x >> (32 - n))))
{
  return (x << n) | (x >> (32U - n));
}

#ifndef C2PULSE
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <unistd.h>
#endif

#include "FemuCrypto.h"
#include "femu_crypto_scan.h"
#include "femu_crypto_decide.h"
_Static_assert(FEMU_JWT_HS256_MIN_SECRET_BYTES == 32U, "femu_crypto_hs256_secret_ok checks 32 bytes");
_Static_assert(SIZE_MAX == UINT64_MAX, "the length kernels of femu_crypto_decide.h count in 64 bits");
_Static_assert(FEMU_CRYPTO_ERR_OOM == 1 && FEMU_CRYPTO_ERR_MALFORMED_JWT == 4 && FEMU_CRYPTO_ERR_UNSUPPORTED_ALG == 5,
               "femu_crypto_jwt_part_error and femu_crypto_jwt_none_verdict answer these codes");

#ifdef FEMU_TEST_ALLOC_COUNTERS
_Thread_local bool femu_crypto_force_scalar;
_Thread_local size_t femu_crypto_encoded_blocks, femu_crypto_decoded_blocks;
#define FEMU_USE_ARM_CRYPTO (!femu_crypto_force_scalar)
#else
#define FEMU_USE_ARM_CRYPTO 1
#endif

#if !defined(C2PULSE) && !defined(__CPROVER__) && !defined(FEMU_SCALAR_SCANS) && \
    defined(__aarch64__) && defined(__ARM_NEON) && !defined(__AARCH64EB__)
#include <arm_neon.h>
#define FEMU_ARM_BASE64 1

#ifdef __ARM_FEATURE_SHA2
#define FEMU_ARM_SHA256 1
#ifdef FEMU_TEST_ALLOC_COUNTERS
static _Thread_local uint64_t g_sha256_hw_blocks = 0U;
#endif
static void sha256_arm(uint32_t *state, const uint8_t *block, const uint32_t *k, uint32_t *w) {
#ifdef FEMU_TEST_ALLOC_COUNTERS
  g_sha256_hw_blocks++;
#endif
  uint32x4_t a = vld1q_u32(state), e = vld1q_u32(state + 4);
  const uint32x4_t initial_a = a, initial_e = e;
  uint32x4_t words[4];
  for (unsigned i = 0; i < 4; ++i)
    words[i] = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(block + 16 * i)));
  for (unsigned i = 0; i < 16; ++i) {
    unsigned j = i & 3U;
    if (i >= 4) {
      uint32x4_t partial = vsha256su0q_u32(words[j], words[(j + 1) & 3]);
      words[j] = vsha256su1q_u32(partial, words[(j + 2) & 3], words[(j + 3) & 3]);
    }
    vst1q_u32(w + 4 * i, words[j]);
    uint32x4_t wk = vaddq_u32(words[j], vld1q_u32(k + 4 * i));
    uint32x4_t old_a = a;
    a = vsha256hq_u32(a, e, wk);
    e = vsha256h2q_u32(e, old_a, wk);
  }
  vst1q_u32(state, vaddq_u32(initial_a, a));
  vst1q_u32(state + 4, vaddq_u32(initial_e, e));
}
#endif
#endif

#ifdef FEMU_TEST_ALLOC_COUNTERS
uint64_t femu_sha256_hw_block_count(void) {
#ifdef FEMU_ARM_SHA256
  return g_sha256_hw_blocks;
#else
  return 0U;
#endif
}
#endif

#if !defined(__CPROVER__) && !defined(FEMU_SCALAR_SCANS) && !defined(C2PULSE) && defined(__aarch64__) && \
    !defined(__AARCH64EB__) && defined(__ARM_FEATURE_CRC32)
#include <arm_acle.h>
#define FEMU_HW_CRC32C_ARM64 1
#endif

_include_pulse(FemuCrc32cSpec,
  module U32 = FStar.UInt32
  (* One bit of the reflected CRC-32C shift register (Castagnoli polynomial 0x1EDC6F41, reflected 0x82F63B78). *)
  let step (c: U32.t) : U32.t =
    if U32.logand c 1ul <> 0ul then U32.logxor (U32.shift_right c 1ul) 2197175160ul else U32.shift_right c 1ul
  let rec steps (c: U32.t) (k: int) : Tot U32.t (decreases (if k > 0 then k else 0)) =
    if k <= 0 then c else steps (step c) (k - 1)
  (* The register after feeding one byte, low bit first. *)
  let byte (crc: U32.t) (b: FStar.UInt8.t) : U32.t = steps (U32.logxor crc (FStar.Int.Cast.uint8_to_uint32 b)) 8
); /* (the `;` ends the block for scripts/check-proved-c.py) */

uint32_t femu_crc32c_byte_sw(uint32_t crc, uint8_t b)
  _ensures((_Bool)_inline_pulse($(return) == FemuCrc32cSpec.byte $(crc) $(b)))
{
  uint32_t c = crc ^ (uint32_t)b;
  uint32_t bit = 0U;
  while (bit < 8U)
    _invariant(bit <= 8U)
    _invariant((_Bool)_inline_pulse(FemuCrc32cSpec.steps $(c) (8 - FStar.UInt32.v $(bit)) == FemuCrc32cSpec.byte $(crc) $(b)))
  {
    if ((c & 1U) != 0U) {
      c = (c >> 1U) ^ 2197175160U; /* 0x82F63B78U (Castagnoli reflected polynomial) */
    } else {
      c = c >> 1U;
    }
    bit = bit + 1U;
  }
  return c;
}

_include_pulse(FemuSha256Sched,
  module U32 = FStar.UInt32
  (* FIPS 180-4 section 6.2.2 step 1: the message schedule recurrence for t from 16 to 63. *)
  let rotr (x: U32.t) (n: nat) : U32.t =
    if 0 < n && n < 32 then U32.uint_to_t (FStar.UInt.logor #32 (FStar.UInt.shift_right #32 (U32.v x) n) (FStar.UInt.shift_left #32 (U32.v x) (32 - n))) else x
  let sig0 (x: U32.t) : U32.t = U32.logxor (U32.logxor (rotr x 7) (rotr x 18)) (U32.shift_right x 3ul)
  let sig1 (x: U32.t) : U32.t = U32.logxor (U32.logxor (rotr x 17) (rotr x 19)) (U32.shift_right x 10ul)
  let next (w16 w15 w7 w2: U32.t) : U32.t =
    Pulse.Lib.C.UInt32.add_wrap (Pulse.Lib.C.UInt32.add_wrap (Pulse.Lib.C.UInt32.add_wrap w16 (sig0 w15)) w7) (sig1 w2)
); /* (the `;` ends the block for scripts/check-proved-c.py) */

_include_pulse(FemuSha256Comp,
  module U32 = FStar.UInt32
  module U8 = FStar.UInt8
  let add (x y: U32.t) : U32.t = Pulse.Lib.C.UInt32.add_wrap x y
  let rotr (x: U32.t) (n: nat) : U32.t = FemuSha256Sched.rotr x n
  let byte_at (blk: Seq.seq U8.t) (i: nat) : U32.t =
    if i < Seq.length blk then FStar.Int.Cast.uint8_to_uint32 (Seq.index blk i) else 0ul
  (* FIPS 180-4 section 6.2.2 step 1: word t of the schedule; words 0..15 are the block read big-endian. *)
  let be (blk: Seq.seq U8.t) (t: nat) : U32.t =
    U32.logor (U32.logor (U32.logor (U32.shift_left (byte_at blk (t * 4)) 24ul) (U32.shift_left (byte_at blk (t * 4 + 1)) 16ul))
                         (U32.shift_left (byte_at blk (t * 4 + 2)) 8ul))
              (byte_at blk (t * 4 + 3))
  let rec wsp (blk: Seq.seq U8.t) (t: nat) : Tot U32.t (decreases t) =
    if t < 16 then be blk t
    else FemuSha256Sched.next (wsp blk (t - 16)) (wsp blk (t - 15)) (wsp blk (t - 7)) (wsp blk (t - 2))
  let wsp_next (blk: Seq.seq U8.t) (t: nat) (w16 w15 w7 w2: U32.t)
    : Lemma (requires t >= 16 /\ w16 == wsp blk (t - 16) /\ w15 == wsp blk (t - 15) /\ w7 == wsp blk (t - 7) /\ w2 == wsp blk (t - 2))
            (ensures FemuSha256Sched.next w16 w15 w7 w2 == wsp blk t) = ()
  (* Section 4.1.2 and 6.2.2 steps 3 and 4: the working variables after each round. *)
  let bs0 (x: U32.t) : U32.t = U32.logxor (U32.logxor (rotr x 2) (rotr x 13)) (rotr x 22)
  let bs1 (x: U32.t) : U32.t = U32.logxor (U32.logxor (rotr x 6) (rotr x 11)) (rotr x 25)
  let ch (e f g: U32.t) : U32.t = U32.logxor (U32.logand e f) (U32.logand (U32.sub 4294967295ul e) g) (* 2^32 - 1 - e is the complement of e *)
  let maj (a b c: U32.t) : U32.t = U32.logxor (U32.logxor (U32.logand a b) (U32.logand a c)) (U32.logand b c)
  type st = { a: U32.t; b: U32.t; c: U32.t; d: U32.t; e: U32.t; f: U32.t; g: U32.t; h: U32.t }
  let round (s: st) (kr wr: U32.t) : st =
    let t1 = add (add (add (add s.h (bs1 s.e)) (ch s.e s.f s.g)) kr) wr in
    let t2 = add (bs0 s.a) (maj s.a s.b s.c) in
    { a = add t1 t2; b = s.a; c = s.b; d = s.c; e = add s.d t1; f = s.e; g = s.f; h = s.g }
  let word (q: Seq.seq U32.t) (i: nat) : U32.t = if i < Seq.length q then Seq.index q i else 0ul
  let init (q: Seq.seq U32.t) : st =
    { a = word q 0; b = word q 1; c = word q 2; d = word q 3; e = word q 4; f = word q 5; g = word q 6; h = word q 7 }
  let rec rounds (q: Seq.seq U32.t) (kt: Seq.seq U32.t) (blk: Seq.seq U8.t) (r: int) : Tot st (decreases (if r > 0 then r else 0)) =
    if r <= 0 then init q else round (rounds q kt blk (r - 1)) (word kt (r - 1)) (wsp blk (r - 1))
  (* at_round and out are opaque so that the callers do not unroll 64 rounds; the lemmas below open them. *)
  [@@"opaque_to_smt"]
  let at_round (q kt: Seq.seq U32.t) (blk: Seq.seq U8.t) (r: int) (a b c d e f g h: U32.t) : prop =
    rounds q kt blk r == { a = a; b = b; c = c; d = d; e = e; f = f; g = g; h = h }
  let round_start (q kt: Seq.seq U32.t) (blk: Seq.seq U8.t)
    : Lemma (at_round q kt blk 0 (word q 0) (word q 1) (word q 2) (word q 3) (word q 4) (word q 5) (word q 6) (word q 7)) =
    reveal_opaque (`%at_round) at_round
  let round_step (q kt: Seq.seq U32.t) (blk: Seq.seq U8.t) (r: nat) (a b c d e f g h kr wr: U32.t)
    : Lemma (requires at_round q kt blk r a b c d e f g h /\ r < Seq.length kt /\ kr == Seq.index kt r /\ wr == wsp blk r)
            (ensures (let t1 = add (add (add (add h (bs1 e)) (ch e f g)) kr) wr in
                      let t2 = add (bs0 a) (maj a b c) in
                      at_round q kt blk (r + 1) (add t1 t2) a b c (add d t1) e f g)) =
    reveal_opaque (`%at_round) at_round
  (* Step 4: word i of the new hash value. *)
  [@@"opaque_to_smt"]
  let out (q kt: Seq.seq U32.t) (blk: Seq.seq U8.t) (i: nat) : U32.t =
    let s = rounds q kt blk 64 in
    add (word q i) (if i = 0 then s.a else if i = 1 then s.b else if i = 2 then s.c else if i = 3 then s.d
                    else if i = 4 then s.e else if i = 5 then s.f else if i = 6 then s.g else s.h)
  let out_words (q kt: Seq.seq U32.t) (blk: Seq.seq U8.t) (a b c d e f g h: U32.t)
    : Lemma (requires at_round q kt blk 64 a b c d e f g h)
            (ensures out q kt blk 0 == add (word q 0) a /\ out q kt blk 1 == add (word q 1) b
                     /\ out q kt blk 2 == add (word q 2) c /\ out q kt blk 3 == add (word q 3) d
                     /\ out q kt blk 4 == add (word q 4) e /\ out q kt blk 5 == add (word q 5) f
                     /\ out q kt blk 6 == add (word q 6) g /\ out q kt blk 7 == add (word q 7) h) =
    reveal_opaque (`%at_round) at_round;
    reveal_opaque (`%out) out
  (* Z3 finds no size_t for the literal index 3 of a goal by itself, so a `forall (k: size_t)` is not instantiated. *)
  let at_index (i: FStar.SizeT.t) (n: nat) : prop = FStar.SizeT.v i == n
  let indices8 (_: unit)
    : Lemma (at_index 0sz 0 /\ at_index 1sz 1 /\ at_index 2sz 2 /\ at_index 3sz 3 /\ at_index 4sz 4 /\ at_index 5sz 5
             /\ at_index 6sz 6 /\ at_index 7sz 7) = ()
); /* (the `;` ends the block for scripts/check-proved-c.py) */

#define FEMU_SHA256_W(k) (_Bool)_inline_pulse($(w[k]) == FemuSha256Comp.wsp (reveal val_block) (SizeT.v $(k)))
#define FEMU_SHA256_OUT(i) (_Bool)_inline_pulse($(state[i]) == FemuSha256Comp.out (reveal val_state) (reveal val_k_tbl) (reveal val_block) i)

/* The small sigma functions of FIPS 180-4 section 4.1.2. */
static inline uint32_t femu_sha256_sig0(uint32_t x)
  _ensures((_Bool)_inline_pulse($(return) == FemuSha256Sched.sig0 $(x)))
{
  return femu_sha256_rotr32(x, 7U) ^ femu_sha256_rotr32(x, 18U) ^ (x >> 3U);
}

static inline uint32_t femu_sha256_sig1(uint32_t x)
  _ensures((_Bool)_inline_pulse($(return) == FemuSha256Sched.sig1 $(x)))
{
  return femu_sha256_rotr32(x, 17U) ^ femu_sha256_rotr32(x, 19U) ^ (x >> 10U);
}

/* Expand the 16 message words in w[0..16) into the whole SHA-256 schedule, as FemuSha256Sched.next. */
static void femu_sha256_schedule(_array uint32_t *w, _array const uint8_t *block)
  _requires(w._length == 64 && block._length == 64)
  _requires(_forall(size_t k, k < 16 ==> FEMU_SHA256_W(k)))
  _ensures(_forall(size_t k, k < 64 ==> FEMU_SHA256_W(k)))
  _ensures(w._length == 64)
  _ensures(_forall(size_t k, k < 16 ==> w[k] == _old(w[k])))
  _ensures(_forall(size_t k, (k >= 16 && k < 64) ==>
                   (_Bool)_inline_pulse($(w[k]) == FemuSha256Sched.next $(w[k - 16]) $(w[k - 15]) $(w[k - 7]) $(w[k - 2]))))
{
  (void)block;
  size_t i = 16U;
  while (i < 64U)
    _invariant(i >= 16U && i <= 64U && w._length == 64)
    _invariant(_forall(size_t k, k < 16 ==> w[k] == _old(w[k])))
    _invariant(_forall(size_t k, k < i ==> FEMU_SHA256_W(k)))
    _invariant(_forall(size_t k, (k >= 16 && k < i) ==>
                   (_Bool)_inline_pulse($(w[k]) == FemuSha256Sched.next $(w[k - 16]) $(w[k - 15]) $(w[k - 7]) $(w[k - 2]))))
  {
    uint32_t w16 = w[i - 16U];
    uint32_t s0 = femu_sha256_sig0(w[i - 15U]);
    uint32_t w7 = w[i - 7U];
    uint32_t s1 = femu_sha256_sig1(w[i - 2U]);
    _ghost_stmt(FemuSha256Comp.wsp_next (reveal val_block) (SizeT.v $(i)) $(w[i - 16U]) $(w[i - 15U]) $(w[i - 7U]) $(w[i - 2U]));
    /* Unsigned 32-bit modular addition (FIPS 180-4 section 6.2.2) */
    w[i] = w16 + s0 + w7 + s1;
    i = i + 1U;
  }
}

/* The big sigma functions, Ch and Maj of FIPS 180-4 section 4.1.2. */
static inline uint32_t femu_sha256_bs0(uint32_t x)
  _ensures((_Bool)_inline_pulse($(return) == FemuSha256Comp.bs0 $(x)))
{
  return femu_sha256_rotr32(x, 2U) ^ femu_sha256_rotr32(x, 13U) ^ femu_sha256_rotr32(x, 22U);
}

static inline uint32_t femu_sha256_bs1(uint32_t x)
  _ensures((_Bool)_inline_pulse($(return) == FemuSha256Comp.bs1 $(x)))
{
  return femu_sha256_rotr32(x, 6U) ^ femu_sha256_rotr32(x, 11U) ^ femu_sha256_rotr32(x, 25U);
}

static inline uint32_t femu_sha256_ch(uint32_t e, uint32_t f, uint32_t g)
  _ensures((_Bool)_inline_pulse($(return) == FemuSha256Comp.ch $(e) $(f) $(g)))
{
  return (e & f) ^ ((~e) & g);
}

static inline uint32_t femu_sha256_maj(uint32_t a, uint32_t b, uint32_t c)
  _ensures((_Bool)_inline_pulse($(return) == FemuSha256Comp.maj $(a) $(b) $(c)))
{
  return (a & b) ^ (a & c) ^ (b & c);
}

/* Word i of a 64-byte block, read big-endian (FIPS 180-4 section 5.2.1). */
static inline uint32_t femu_sha256_be_word(_array const uint8_t *block, size_t i)
  _requires(block._length == 64 && i < 16)
  _ensures((_Bool)_inline_pulse($(return) == FemuSha256Comp.be (reveal val_block) (SizeT.v $(i))))
{
  size_t off = i * 4U;
  uint32_t b0 = (uint32_t)block[off];
  uint32_t b1 = (uint32_t)block[off + 1U];
  uint32_t b2 = (uint32_t)block[off + 2U];
  uint32_t b3 = (uint32_t)block[off + 3U];
  return (b0 << 24U) | (b1 << 16U) | (b2 << 8U) | b3;
}

/* The 16 message words of a block into w[0..16). */
static inline void femu_sha256_load(_array uint32_t *w, _array const uint8_t *block)
  _requires(w._length == 64 && block._length == 64)
  _ensures(w._length == 64)
  _ensures(_forall(size_t k, k < 16 ==> FEMU_SHA256_W(k)))
{
  size_t i = 0U;
  while (i < 16U)
    _invariant(i <= 16U && w._length == 64)
    _invariant(_forall(size_t k, k < i ==> FEMU_SHA256_W(k)))
  {
    w[i] = femu_sha256_be_word(block, i);
    i = i + 1U;
  }
}

/* The 64 rounds over an expanded schedule: the working variables a..h into out[0..8). */
static inline void femu_sha256_rounds(_array const uint32_t *state, _array const uint8_t *block, _array const uint32_t *k_tbl,
                                      _array const uint32_t *w, _array uint32_t *out)
  _requires(state._length == 8 && block._length == 64 && k_tbl._length == 64 && w._length == 64 && out._length == 8)
  _requires(_forall(size_t k, k < 64 ==> FEMU_SHA256_W(k)))
  _ensures(out._length == 8)
  _ensures((_Bool)_inline_pulse(FemuSha256Comp.at_round (reveal val_state) (reveal val_k_tbl) (reveal val_block) 64
                                $(out[0]) $(out[1]) $(out[2]) $(out[3]) $(out[4]) $(out[5]) $(out[6]) $(out[7])))
{
  (void)block;
  uint32_t a = state[0U];
  uint32_t b = state[1U];
  uint32_t c = state[2U];
  uint32_t d = state[3U];
  uint32_t e = state[4U];
  uint32_t f = state[5U];
  uint32_t g = state[6U];
  uint32_t h = state[7U];

  _ghost_stmt(FemuSha256Comp.round_start (reveal val_state) (reveal val_k_tbl) (reveal val_block));
  size_t r = 0U;
  while (r < 64U)
    _invariant(r <= 64U && out._length == 8)
    _invariant((_Bool)_inline_pulse(FemuSha256Comp.at_round (reveal val_state) (reveal val_k_tbl) (reveal val_block) (SizeT.v $(r))
                                    $(a) $(b) $(c) $(d) $(e) $(f) $(g) $(h)))
  {
    _ghost_stmt(FemuSha256Comp.round_step (reveal val_state) (reveal val_k_tbl) (reveal val_block) (SizeT.v $(r))
                                          $(a) $(b) $(c) $(d) $(e) $(f) $(g) $(h) $(k_tbl[r]) $(w[r]));
    uint32_t S1 = femu_sha256_bs1(e);
    uint32_t ch = femu_sha256_ch(e, f, g);
    uint32_t temp1 = h + S1 + ch + k_tbl[r] + w[r];
    uint32_t S0 = femu_sha256_bs0(a);
    uint32_t maj = femu_sha256_maj(a, b, c);
    uint32_t temp2 = S0 + maj;

    h = g;
    g = f;
    f = e;
    e = d + temp1;
    d = c;
    c = b;
    b = a;
    a = temp1 + temp2;
    r = r + 1U;
  }

  out[0U] = a;
  out[1U] = b;
  out[2U] = c;
  out[3U] = d;
  out[4U] = e;
  out[5U] = f;
  out[6U] = g;
  out[7U] = h;
}

#define FEMU_SHA256_SUM(i) (_Bool)_inline_pulse($(state[i]) == FemuSha256Comp.add $(_old(state[i])) $(v[i]))

/* Step 4: add the working variables to the hash value. */
static inline void femu_sha256_add_words(_array uint32_t *state, _array const uint32_t *v)
  _requires(state._length == 8 && v._length == 8)
  _ensures(state._length == 8)
  _ensures(FEMU_SHA256_SUM(0) && FEMU_SHA256_SUM(1) && FEMU_SHA256_SUM(2) && FEMU_SHA256_SUM(3))
  _ensures(FEMU_SHA256_SUM(4) && FEMU_SHA256_SUM(5) && FEMU_SHA256_SUM(6) && FEMU_SHA256_SUM(7))
{
  size_t i = 0U;
  while (i < 8U)
    _invariant(i <= 8U && state._length == 8)
    _invariant(_forall(size_t k, k < i ==> (_Bool)_inline_pulse($(state[k]) == FemuSha256Comp.add $(_old(state[k])) $(v[k]))))
    _invariant(_forall(size_t k, (k >= i && k < 8) ==> state[k] == _old(state[k])))
  {
    state[i] = state[i] + v[i];
    i = i + 1U;
  }
  _ghost_stmt(FemuSha256Comp.indices8 ());
}

static void femu_sha256_compress_block(_array uint32_t *state,
                                _array const uint8_t *block,
                                _array const uint32_t *k_tbl,
                                _array uint32_t *w)
  _requires(state._length == 8 && block._length == 64 && k_tbl._length == 64 && w._length == 64)
  _ensures(state._length == 8)
  _ensures(FEMU_SHA256_OUT(0) && FEMU_SHA256_OUT(1) && FEMU_SHA256_OUT(2) && FEMU_SHA256_OUT(3))
  _ensures(FEMU_SHA256_OUT(4) && FEMU_SHA256_OUT(5) && FEMU_SHA256_OUT(6) && FEMU_SHA256_OUT(7))
{
#ifdef FEMU_ARM_SHA256
  if (FEMU_USE_ARM_CRYPTO) {
    sha256_arm(state, block, k_tbl, w);
    return;
  }
#endif
  femu_sha256_load(w, block);
  femu_sha256_schedule(w, block);

  uint32_t v[8] = {0U};
  v[0U] = state[0U]; /* a write, so that PAL does not pass the constant initializer as the first implicit argument */
  femu_sha256_rounds(state, block, k_tbl, w, v);
  _ghost_stmt(FemuSha256Comp.out_words (reveal val_state) (reveal val_k_tbl) (reveal val_block) $(v[0U]) $(v[1U]) $(v[2U]) $(v[3U])
                                       $(v[4U]) $(v[5U]) $(v[6U]) $(v[7U]));
  femu_sha256_add_words(state, v);
}

/* ChaCha20 quarter round. Each pointer owns a different word of the state. */
_include_pulse(FemuChachaSpec,
  module U32 = FStar.UInt32
  let add (x y: U32.t) : U32.t = Pulse.Lib.C.UInt32.add_wrap x y
  let rotr (x: U32.t) (n: nat) : U32.t =
    if 0 < n && n < 32 then U32.uint_to_t (FStar.UInt.logor #32 (FStar.UInt.shift_right #32 (U32.v x) n) (FStar.UInt.shift_left #32 (U32.v x) (32 - n))) else x
  (* RFC 8439 section 2.1: a += b; d ^= a; d <<<= 16; c += d; b ^= c; b <<<= 12; a += b; d ^= a; d <<<= 8; c += d;
     b ^= c; b <<<= 7. A left rotation by n is the right rotation by 32 - n. *)
  let a1 (a b: U32.t) : U32.t = add a b
  let d1 (a b d: U32.t) : U32.t = rotr (U32.logxor d (a1 a b)) 16
  let c1 (a b c d: U32.t) : U32.t = add c (d1 a b d)
  let b1 (a b c d: U32.t) : U32.t = rotr (U32.logxor b (c1 a b c d)) 20
  let qa (a b c d: U32.t) : U32.t = add (a1 a b) (b1 a b c d)
  let qd (a b c d: U32.t) : U32.t = rotr (U32.logxor (d1 a b d) (qa a b c d)) 24
  let qc (a b c d: U32.t) : U32.t = add (c1 a b c d) (qd a b c d)
  let qb (a b c d: U32.t) : U32.t = rotr (U32.logxor (b1 a b c d) (qc a b c d)) 25
); /* (the `;` ends the block for scripts/check-proved-c.py) */

#define FEMU_CHACHA_Q(p, f) ((_Bool)_inline_pulse($(*p) == FemuChachaSpec.f $(_old(*a)) $(_old(*b)) $(_old(*c)) $(_old(*d))))

static inline void rsa_quarter(uint32_t *a, uint32_t *b, uint32_t *c, uint32_t *d)
  _ensures(FEMU_CHACHA_Q(a, qa))
  _ensures(FEMU_CHACHA_Q(b, qb))
  _ensures(FEMU_CHACHA_Q(c, qc))
  _ensures(FEMU_CHACHA_Q(d, qd))
{
  uint32_t x = *a;
  uint32_t y = *b;
  uint32_t z = *c;
  uint32_t w = *d;
  x = x + y;
  w = femu_sha256_rotr32(w ^ x, 16U);
  z = z + w;
  y = femu_sha256_rotr32(y ^ z, 20U);
  x = x + y;
  w = femu_sha256_rotr32(w ^ x, 24U);
  z = z + w;
  y = femu_sha256_rotr32(y ^ z, 25U);
  *a = x;
  *b = y;
  *c = z;
  *d = w;
}

#ifndef C2PULSE

static const uint32_t kSha256RoundConstants[64] = {
    0x428A2F98U, 0x71374491U, 0xB5C0FBCFU, 0xE9B5DBA5U,
    0x3956C25BU, 0x59F111F1U, 0x923F82A4U, 0xAB1C5ED5U,
    0xD807AA98U, 0x12835B01U, 0x243185BEU, 0x550C7DC3U,
    0x72BE5D74U, 0x80DEB1FEU, 0x9BDC06A7U, 0xC19BF174U,
    0xE49B69C1U, 0xEFBE4786U, 0x0FC19DC6U, 0x240CA1CCU,
    0x2DE92C6FU, 0x4A7484AAU, 0x5CB0A9DCU, 0x76F988DAU,
    0x983E5152U, 0xA831C66DU, 0xB00327C8U, 0xBF597FC7U,
    0xC6E00BF3U, 0xD5A79147U, 0x06CA6351U, 0x14292967U,
    0x27B70A85U, 0x2E1B2138U, 0x4D2C6DFCU, 0x53380D13U,
    0x650A7354U, 0x766A0ABBU, 0x81C2C92EU, 0x92722C85U,
    0xA2BFE8A1U, 0xA81A664BU, 0xC24B8B70U, 0xC76C51A3U,
    0xD192E819U, 0xD6990624U, 0xF40E3585U, 0x106AA070U,
    0x19A4C116U, 0x1E376C08U, 0x2748774CU, 0x34B0BCB5U,
    0x391C0CB3U, 0x4ED8AA4AU, 0x5B9CCA4FU, 0x682E6FF3U,
    0x748F82EEU, 0x78A5636FU, 0x84C87814U, 0x8CC70208U,
    0x90BEFFFAU, 0xA4506CEBU, 0xBEF9A3F7U, 0xC67178F2U
};

static void secure_zero_mem(void *p, size_t n) {
  volatile uint8_t *vp = (volatile uint8_t *)p;
  for (size_t i = 0U; i < n; i++) {
    vp[i] = 0U;
  }
}

bool femu_ct_slice_eq(femu_slice_t a, femu_slice_t b) {
  if (a.len != b.len) {
    return false;
  }
  if (a.len == 0U) {
    return true;
  }
  if (a.ptr == NULL || b.ptr == NULL) {
    return false;
  }
  size_t off = 0U;
  uint8_t diff_any = 0U;
  while (a.len - off > (size_t)UINT32_MAX) {
    bool chunk_eq = FemuCrypto_ct_memeq(
        (uint8_t *)(uintptr_t)(a.ptr + off),
        (uint8_t *)(uintptr_t)(b.ptr + off),
        UINT32_MAX);
    diff_any |= (uint8_t)(chunk_eq ? 0U : 1U);
    off += (size_t)UINT32_MAX;
  }
  bool tail_eq = FemuCrypto_ct_memeq(
      (uint8_t *)(uintptr_t)(a.ptr + off),
      (uint8_t *)(uintptr_t)(b.ptr + off),
      (uint32_t)(a.len - off));
  diff_any |= (uint8_t)(tail_eq ? 0U : 1U);
  return diff_any == 0U;
}

/* --- Base64url (unpadded RFC 7515) & Standard Base64 (padded RFC 4648) --- */

/* CBMC compares both tables with the extracted F* functions for every input. */
static const uint8_t b64std_alphabet[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
static const uint8_t b64std_inverse[256] = {
  255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255,
  255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255,
  255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255,  62, 255, 255, 255,  63,
   52,  53,  54,  55,  56,  57,  58,  59,  60,  61, 255, 255, 255, 255, 255, 255,
  255,   0,   1,   2,   3,   4,   5,   6,   7,   8,   9,  10,  11,  12,  13,  14,
   15,  16,  17,  18,  19,  20,  21,  22,  23,  24,  25, 255, 255, 255, 255, 255,
  255,  26,  27,  28,  29,  30,  31,  32,  33,  34,  35,  36,  37,  38,  39,  40,
   41,  42,  43,  44,  45,  46,  47,  48,  49,  50,  51, 255, 255, 255, 255, 255,
  255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255,
  255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255,
  255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255,
  255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255,
  255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255,
  255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255,
  255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255,
  255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255,
};

#ifdef FEMU_ARM_BASE64
static size_t encode_blocks(femu_slice_t raw, uint8_t *dst, const uint8_t *alphabet) {
  if (!FEMU_USE_ARM_CRYPTO) return 0;
  uint8x16x4_t table = vld1q_u8_x4(alphabet);
  uint8x16_t mask = vdupq_n_u8(63);
  size_t i = 0;
  for (; raw.len - i >= 48; i += 48, dst += 64) {
    uint8x16x3_t in = vld3q_u8(raw.ptr + i);
    uint8x16_t a = in.val[0], b = in.val[1], c = in.val[2];
    uint8x16x4_t out;
    out.val[0] = vqtbl4q_u8(table, vshrq_n_u8(a, 2));
    out.val[1] = vqtbl4q_u8(table, vandq_u8(mask, vsriq_n_u8(vshlq_n_u8(a, 4), b, 4)));
    out.val[2] = vqtbl4q_u8(table, vandq_u8(mask, vsriq_n_u8(vshlq_n_u8(b, 2), c, 6)));
    out.val[3] = vqtbl4q_u8(table, vandq_u8(mask, c));
    vst4q_u8(dst, out);
#ifdef FEMU_TEST_ALLOC_COUNTERS
    ++femu_crypto_encoded_blocks;
#endif
  }
  return i;
}

static bool decode_blocks(const uint8_t *src, size_t len, uint8_t *dst, bool url, size_t *used) {
  if (!FEMU_USE_ARM_CRYPTO) return true;
  uint8x16x4_t lo = vld1q_u8_x4(b64std_inverse), hi = vld1q_u8_x4(b64std_inverse + 64);
  if (url) {
    /* Replace '+' and '/' with '-' and '_' in the two ASCII tables. */
    lo.val[2] = vsetq_lane_u8(255, lo.val[2], 11);
    lo.val[2] = vsetq_lane_u8(255, lo.val[2], 15);
    lo.val[2] = vsetq_lane_u8(62, lo.val[2], 13);
    hi.val[1] = vsetq_lane_u8(63, hi.val[1], 15);
  }
  size_t blocks = femu_crypto_simd_blocks(len, *used);
  for (size_t k = 0U; k < blocks; ++k, *used += 64, dst += 48) {
    uint8x16x4_t in = vld4q_u8(src + *used);
    uint8x16_t bad = vdupq_n_u8(0);
    for (unsigned j = 0; j < 4; ++j) {
      uint8x16_t x = in.val[j];
      uint8x16_t y = vqtbx4q_u8(vqtbl4q_u8(lo, x), hi, vsubq_u8(x, vdupq_n_u8(64)));
      bad = vorrq_u8(bad, vorrq_u8(x, y));
      in.val[j] = y;
    }
    if (vmaxvq_u8(bad) >= 128) return false;
    uint8x16x3_t out;
    out.val[0] = vorrq_u8(vshlq_n_u8(in.val[0], 2), vshrq_n_u8(in.val[1], 4));
    out.val[1] = vorrq_u8(vshlq_n_u8(in.val[1], 4), vshrq_n_u8(in.val[2], 2));
    out.val[2] = vorrq_u8(vshlq_n_u8(in.val[2], 6), in.val[3]);
    vst3q_u8(dst, out);
#ifdef FEMU_TEST_ALLOC_COUNTERS
    ++femu_crypto_decoded_blocks;
#endif
  }
  return true;
}
#endif

femu_crypto_err_t femu_base64url_encode(femu_slice_t raw,
                                        femu_arena_t *arena,
                                        femu_slice_t *out_b64) {
  if (arena == NULL || out_b64 == NULL || (raw.len > 0U && raw.ptr == NULL)) {
    return FEMU_CRYPTO_ERR_INVALID_INPUT;
  }
  uint64_t enc_u64 = 0ULL;
  if (!femu_b64url_encoded_len((uint64_t)raw.len, &enc_u64) || enc_u64 > (uint64_t)SIZE_MAX) {
    return FEMU_CRYPTO_ERR_OOM;
  }
  size_t enc_len = (size_t)enc_u64;
  if (enc_len == 0U) {
    *out_b64 = femu_slice_from_bytes((const uint8_t *)"", 0U);
    return FEMU_CRYPTO_OK;
  }
  uint8_t *dst = (uint8_t *)femu_arena_alloc_aligned(arena, enc_len, 1U);
  if (dst == NULL) {
    return FEMU_CRYPTO_ERR_OOM;
  }

  size_t i = 0U, o = 0U;
#ifdef FEMU_ARM_BASE64
  i = encode_blocks(raw, dst, (const uint8_t *)"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_");
  o = i / 3U * 4U;
#endif
  while (raw.len - i >= 3U) {
    uint32_t bits = ((uint32_t)raw.ptr[i] << 16U) |
                    ((uint32_t)raw.ptr[i + 1U] << 8U) |
                    (uint32_t)raw.ptr[i + 2U];
    dst[o]      = FemuCrypto_b64url_encode_sextet((uint8_t)((bits >> 18U) & 0x3FU));
    dst[o + 1U] = FemuCrypto_b64url_encode_sextet((uint8_t)((bits >> 12U) & 0x3FU));
    dst[o + 2U] = FemuCrypto_b64url_encode_sextet((uint8_t)((bits >> 6U) & 0x3FU));
    dst[o + 3U] = FemuCrypto_b64url_encode_sextet((uint8_t)(bits & 0x3FU));
    i += 3U;
    o += 4U;
  }
  size_t rem = raw.len - i;
  if (rem == 1U) {
    uint32_t bits = (uint32_t)raw.ptr[i] << 16U;
    dst[o]      = FemuCrypto_b64url_encode_sextet((uint8_t)((bits >> 18U) & 0x3FU));
    dst[o + 1U] = FemuCrypto_b64url_encode_sextet((uint8_t)((bits >> 12U) & 0x3FU));
  } else if (rem == 2U) {
    uint32_t bits = ((uint32_t)raw.ptr[i] << 16U) | ((uint32_t)raw.ptr[i + 1U] << 8U);
    dst[o]      = FemuCrypto_b64url_encode_sextet((uint8_t)((bits >> 18U) & 0x3FU));
    dst[o + 1U] = FemuCrypto_b64url_encode_sextet((uint8_t)((bits >> 12U) & 0x3FU));
    dst[o + 2U] = FemuCrypto_b64url_encode_sextet((uint8_t)((bits >> 6U) & 0x3FU));
  }

  *out_b64 = femu_slice_from_bytes(dst, enc_len);
  return FEMU_CRYPTO_OK;
}

femu_crypto_err_t femu_base64url_decode_ex(femu_slice_t b64,
                                           bool reject_nonzero_trailing_bits,
                                           femu_arena_t *arena,
                                           femu_slice_t *out_raw) {
  if (arena == NULL || out_raw == NULL || (b64.len > 0U && b64.ptr == NULL)) {
    return FEMU_CRYPTO_ERR_INVALID_INPUT;
  }
  uint64_t dec_u64 = 0ULL;
  if (!femu_b64url_decoded_len((uint64_t)b64.len, &dec_u64)) {
    return FEMU_CRYPTO_ERR_INVALID_BASE64;
  }
  size_t dec_len = (size_t)dec_u64;
  if (dec_len == 0U) {
    *out_raw = femu_slice_from_bytes((const uint8_t *)"", 0U);
    return FEMU_CRYPTO_OK;
  }
  uint8_t *dst = (uint8_t *)femu_arena_alloc_aligned(arena, dec_len, 1U);
  if (dst == NULL) {
    return FEMU_CRYPTO_ERR_OOM;
  }

  size_t i = 0U, o = 0U;
#ifdef FEMU_ARM_BASE64
  if (!decode_blocks(b64.ptr, b64.len, dst, true, &i)) return FEMU_CRYPTO_ERR_INVALID_BASE64;
  o = i / 4U * 3U;
#endif
  while (b64.len - i >= 4U) {
    uint8_t s0 = FemuCrypto_b64url_decode_byte(b64.ptr[i]);
    uint8_t s1 = FemuCrypto_b64url_decode_byte(b64.ptr[i + 1U]);
    uint8_t s2 = FemuCrypto_b64url_decode_byte(b64.ptr[i + 2U]);
    uint8_t s3 = FemuCrypto_b64url_decode_byte(b64.ptr[i + 3U]);
    if ((s0 | s1 | s2 | s3) >= 64U) {
      return FEMU_CRYPTO_ERR_INVALID_BASE64;
    }
    uint32_t bits = ((uint32_t)s0 << 18U) | ((uint32_t)s1 << 12U) |
                    ((uint32_t)s2 << 6U) | (uint32_t)s3;
    dst[o]      = (uint8_t)(bits >> 16U);
    dst[o + 1U] = (uint8_t)(bits >> 8U);
    dst[o + 2U] = (uint8_t)bits;
    i += 4U;
    o += 3U;
  }
  size_t rem = b64.len - i;
  if (rem == 2U) {
    uint8_t s0 = FemuCrypto_b64url_decode_byte(b64.ptr[i]);
    uint8_t s1 = FemuCrypto_b64url_decode_byte(b64.ptr[i + 1U]);
    if ((s0 | s1) >= 64U) {
      return FEMU_CRYPTO_ERR_INVALID_BASE64;
    }
    if (reject_nonzero_trailing_bits && (s1 & 0x0FU) != 0U) {
      return FEMU_CRYPTO_ERR_INVALID_BASE64;
    }
    dst[o] = (uint8_t)((s0 << 2U) | (s1 >> 4U));
  } else if (rem == 3U) {
    uint8_t s0 = FemuCrypto_b64url_decode_byte(b64.ptr[i]);
    uint8_t s1 = FemuCrypto_b64url_decode_byte(b64.ptr[i + 1U]);
    uint8_t s2 = FemuCrypto_b64url_decode_byte(b64.ptr[i + 2U]);
    if ((s0 | s1 | s2) >= 64U) {
      return FEMU_CRYPTO_ERR_INVALID_BASE64;
    }
    if (reject_nonzero_trailing_bits && (s2 & 0x03U) != 0U) {
      return FEMU_CRYPTO_ERR_INVALID_BASE64;
    }
    uint32_t bits = ((uint32_t)s0 << 12U) | ((uint32_t)s1 << 6U) | (uint32_t)s2;
    dst[o]      = (uint8_t)(bits >> 10U);
    dst[o + 1U] = (uint8_t)(bits >> 2U);
  }

  *out_raw = femu_slice_from_bytes(dst, dec_len);
  return FEMU_CRYPTO_OK;
}

femu_crypto_err_t femu_base64_std_encode(femu_slice_t raw,
                                         femu_arena_t *arena,
                                         femu_slice_t *out_b64) {
  if (arena == NULL || out_b64 == NULL || (raw.len > 0U && raw.ptr == NULL)) {
    return FEMU_CRYPTO_ERR_INVALID_INPUT;
  }
  if (raw.len == 0U) {
    *out_b64 = femu_slice_from_bytes((const uint8_t *)"", 0U);
    return FEMU_CRYPTO_OK;
  }
  if (raw.len > (SIZE_MAX / 4U) * 3U) {
    return FEMU_CRYPTO_ERR_OOM;
  }
  size_t groups = (raw.len / 3U) + ((raw.len % 3U) != 0U ? 1U : 0U);
  size_t enc_len = groups * 4U;
  uint8_t *dst = (uint8_t *)femu_arena_alloc_aligned(arena, enc_len, 1U);
  if (dst == NULL) {
    return FEMU_CRYPTO_ERR_OOM;
  }

  size_t i = 0U, o = 0U;
#ifdef FEMU_ARM_BASE64
  i = encode_blocks(raw, dst, b64std_alphabet);
  o = i / 3U * 4U;
#endif
  while (raw.len - i >= 3U) {
    uint32_t bits = ((uint32_t)raw.ptr[i] << 16U) |
                    ((uint32_t)raw.ptr[i + 1U] << 8U) |
                    (uint32_t)raw.ptr[i + 2U];
    dst[o]      = b64std_alphabet[(bits >> 18U) & 0x3FU];
    dst[o + 1U] = b64std_alphabet[(bits >> 12U) & 0x3FU];
    dst[o + 2U] = b64std_alphabet[(bits >> 6U) & 0x3FU];
    dst[o + 3U] = b64std_alphabet[bits & 0x3FU];
    i += 3U;
    o += 4U;
  }
  size_t rem = raw.len - i;
  if (rem == 1U) {
    uint32_t bits = (uint32_t)raw.ptr[i] << 16U;
    dst[o]      = FemuCrypto_b64std_encode_sextet((uint8_t)((bits >> 18U) & 0x3FU));
    dst[o + 1U] = FemuCrypto_b64std_encode_sextet((uint8_t)((bits >> 12U) & 0x3FU));
    dst[o + 2U] = '=';
    dst[o + 3U] = '=';
  } else if (rem == 2U) {
    uint32_t bits = ((uint32_t)raw.ptr[i] << 16U) | ((uint32_t)raw.ptr[i + 1U] << 8U);
    dst[o]      = FemuCrypto_b64std_encode_sextet((uint8_t)((bits >> 18U) & 0x3FU));
    dst[o + 1U] = FemuCrypto_b64std_encode_sextet((uint8_t)((bits >> 12U) & 0x3FU));
    dst[o + 2U] = FemuCrypto_b64std_encode_sextet((uint8_t)((bits >> 6U) & 0x3FU));
    dst[o + 3U] = '=';
  }

  *out_b64 = femu_slice_from_bytes(dst, enc_len);
  return FEMU_CRYPTO_OK;
}

femu_crypto_err_t femu_base64_std_decode(femu_slice_t b64,
                                         femu_arena_t *arena,
                                         femu_slice_t *out_raw) {
  if (arena == NULL || out_raw == NULL || (b64.len > 0U && b64.ptr == NULL)) {
    return FEMU_CRYPTO_ERR_INVALID_INPUT;
  }
  if (b64.len == 0U) {
    *out_raw = femu_slice_from_bytes((const uint8_t *)"", 0U);
    return FEMU_CRYPTO_OK;
  }
  if ((b64.len & 3U) != 0U) {
    return FEMU_CRYPTO_ERR_INVALID_BASE64;
  }
  size_t pad = femu_crypto_b64_pad(b64.ptr, b64.len);
  size_t unpadded_len = b64.len - pad;
  size_t dec_len = femu_crypto_b64_decoded_len(b64.len, pad);
  uint8_t *dst = (uint8_t *)femu_arena_alloc_aligned(arena, dec_len, 1U);
  if (dst == NULL) {
    return FEMU_CRYPTO_ERR_OOM;
  }

  size_t full_limit = pad == 0U ? b64.len : (b64.len - 4U);
  size_t i = 0U, o = 0U;
#ifdef FEMU_ARM_BASE64
  if (!decode_blocks(b64.ptr, full_limit, dst, false, &i)) return FEMU_CRYPTO_ERR_INVALID_BASE64;
  o = i / 4U * 3U;
#endif
  while (i < full_limit) {
    uint8_t s0 = b64std_inverse[b64.ptr[i]];
    uint8_t s1 = b64std_inverse[b64.ptr[i + 1U]];
    uint8_t s2 = b64std_inverse[b64.ptr[i + 2U]];
    uint8_t s3 = b64std_inverse[b64.ptr[i + 3U]];
    if ((s0 | s1 | s2 | s3) >= 64U) {
      return FEMU_CRYPTO_ERR_INVALID_BASE64;
    }
    uint32_t bits = ((uint32_t)s0 << 18U) | ((uint32_t)s1 << 12U) |
                    ((uint32_t)s2 << 6U) | (uint32_t)s3;
    dst[o]      = (uint8_t)(bits >> 16U);
    dst[o + 1U] = (uint8_t)(bits >> 8U);
    dst[o + 2U] = (uint8_t)bits;
    i += 4U;
    o += 3U;
  }

  if (pad == 2U) {
    uint8_t s0 = FemuCrypto_b64std_decode_byte(b64.ptr[i]);
    uint8_t s1 = FemuCrypto_b64std_decode_byte(b64.ptr[i + 1U]);
    if (!femu_crypto_b64_tail_ok(s0, s1, 0U, 2U, unpadded_len == i + 2U)) {
      return FEMU_CRYPTO_ERR_INVALID_BASE64;
    }
    dst[o] = (uint8_t)((s0 << 2U) | (s1 >> 4U));
  } else if (pad == 1U) {
    uint8_t s0 = FemuCrypto_b64std_decode_byte(b64.ptr[i]);
    uint8_t s1 = FemuCrypto_b64std_decode_byte(b64.ptr[i + 1U]);
    uint8_t s2 = FemuCrypto_b64std_decode_byte(b64.ptr[i + 2U]);
    if (!femu_crypto_b64_tail_ok(s0, s1, s2, 1U, unpadded_len == i + 3U)) {
      return FEMU_CRYPTO_ERR_INVALID_BASE64;
    }
    uint32_t bits = ((uint32_t)s0 << 12U) | ((uint32_t)s1 << 6U) | (uint32_t)s2;
    dst[o]      = (uint8_t)(bits >> 10U);
    dst[o + 1U] = (uint8_t)(bits >> 2U);
  }

  *out_raw = femu_slice_from_bytes(dst, dec_len);
  return FEMU_CRYPTO_OK;
}

femu_crypto_err_t femu_base64_std_decode_task_body(femu_slice_t b64, femu_arena_t *arena, femu_slice_t *out_raw) {
  if (arena == NULL || out_raw == NULL || (b64.len > 0U && b64.ptr == NULL)) {
    return FEMU_CRYPTO_ERR_INVALID_INPUT;
  }
  size_t capacity = (b64.len / 4U) * 3U + ((b64.len % 4U) * 3U) / 4U;
  uint8_t *dst = (uint8_t *)femu_arena_alloc_aligned(arena, capacity == 0U ? 1U : capacity, 1U);
  if (dst == NULL) return FEMU_CRYPTO_ERR_OOM;
  uint32_t acc = 0U;
  unsigned bits = 0U;
  size_t out = 0U;
  for (size_t i = 0U; i < b64.len; i++) {
    uint8_t byte = b64.ptr[i];
    if (byte == '=' || byte == ' ' || byte == '\t' || byte == '\n' || byte == '\r' || byte == '\f') continue;
    uint8_t digit = FemuCrypto_b64std_decode_byte(byte);
    if (digit >= 64U) return FEMU_CRYPTO_ERR_INVALID_BASE64;
    acc = (acc << 6U) | (uint32_t)digit;
    bits += 6U;
    if (bits >= 8U) {
      bits -= 8U;
      dst[out++] = (uint8_t)(acc >> bits);
    }
  }
  *out_raw = femu_slice_from_bytes(dst, out);
  return FEMU_CRYPTO_OK;
}

/* --- FIPS 180-4 SHA-256 & RFC 2104 HMAC-SHA256 --- */

void femu_sha256_init(femu_sha256_ctx_t *ctx) {
  if (ctx == NULL) return;
  memset(ctx, 0, sizeof(*ctx));
  ctx->state[0U] = 0x6A09E667U;
  ctx->state[1U] = 0xBB67AE85U;
  ctx->state[2U] = 0x3C6EF372U;
  ctx->state[3U] = 0xA54FF53AU;
  ctx->state[4U] = 0x510E527FU;
  ctx->state[5U] = 0x9B05688CU;
  ctx->state[6U] = 0x1F83D9ABU;
  ctx->state[7U] = 0x5BE0CD19U;
}

void femu_sha256_update(femu_sha256_ctx_t *ctx, const uint8_t *data, size_t len) {
  if (ctx == NULL || len == 0U || data == NULL) {
    return;
  }
  if ((uint64_t)len > FEMU_SHA256_MAX_INPUT_BYTES - ctx->total_bytes) {
    ctx->length_overflow = true;
  }
  ctx->total_bytes += (uint64_t)len;
  size_t pos = 0U;

  if (ctx->buf_used > 0U) {
    size_t space = FEMU_SHA256_BLOCK_BYTES - (size_t)ctx->buf_used;
    if (len < space) {
      memcpy(ctx->buf + ctx->buf_used, data, len);
      ctx->buf_used += (uint32_t)len;
      return;
    }
    memcpy(ctx->buf + ctx->buf_used, data, space);
    femu_sha256_compress_block(ctx->state, ctx->buf, kSha256RoundConstants, ctx->w_sched);
    ctx->buf_used = 0U;
    pos += space;
  }

  while (len - pos >= FEMU_SHA256_BLOCK_BYTES) {
    femu_sha256_compress_block(ctx->state, data + pos, kSha256RoundConstants, ctx->w_sched);
    pos += FEMU_SHA256_BLOCK_BYTES;
  }

  if (pos < len) {
    size_t rem = len - pos;
    memcpy(ctx->buf, data + pos, rem);
    ctx->buf_used = (uint32_t)rem;
  }
}

bool femu_sha256_final_ok(femu_sha256_ctx_t *ctx, uint8_t out_digest[FEMU_SHA256_DIGEST_BYTES]) {
  if (ctx == NULL || out_digest == NULL) {
    return false;
  }
  if (ctx->length_overflow) {
    memset(out_digest, 0, FEMU_SHA256_DIGEST_BYTES);
    secure_zero_mem(ctx, sizeof(*ctx));
    return false;
  }
  uint64_t total_bits = ctx->total_bytes * 8ULL;
  ctx->buf[ctx->buf_used++] = 0x80U;

  if (ctx->buf_used > 56U) {
    memset(ctx->buf + ctx->buf_used, 0, FEMU_SHA256_BLOCK_BYTES - (size_t)ctx->buf_used);
    femu_sha256_compress_block(ctx->state, ctx->buf, kSha256RoundConstants, ctx->w_sched);
    ctx->buf_used = 0U;
  }
  memset(ctx->buf + ctx->buf_used, 0, 56U - (size_t)ctx->buf_used);
  for (uint32_t i = 0U; i < 8U; i++) {
    ctx->buf[56U + i] = (uint8_t)(total_bits >> ((7U - i) * 8U));
  }
  femu_sha256_compress_block(ctx->state, ctx->buf, kSha256RoundConstants, ctx->w_sched);

  for (uint32_t i = 0U; i < 8U; i++) {
    uint32_t w = ctx->state[i];
    out_digest[i * 4U]      = (uint8_t)(w >> 24U);
    out_digest[i * 4U + 1U] = (uint8_t)(w >> 16U);
    out_digest[i * 4U + 2U] = (uint8_t)(w >> 8U);
    out_digest[i * 4U + 3U] = (uint8_t)w;
  }
  secure_zero_mem(ctx, sizeof(*ctx));
  return true;
}

void femu_sha256_final(femu_sha256_ctx_t *ctx, uint8_t out_digest[FEMU_SHA256_DIGEST_BYTES]) {
  (void)femu_sha256_final_ok(ctx, out_digest);
}

void femu_sha256(femu_slice_t data, uint8_t out_digest[FEMU_SHA256_DIGEST_BYTES]) {
  femu_sha256_ctx_t ctx;
  femu_sha256_init(&ctx);
  if (data.len > 0U && data.ptr != NULL) {
    femu_sha256_update(&ctx, data.ptr, data.len);
  }
  femu_sha256_final(&ctx, out_digest);
}

bool femu_hmac_sha256_ok(femu_slice_t key,
                         femu_slice_t message,
                         uint8_t out_mac[FEMU_SHA256_DIGEST_BYTES]) {
  if (out_mac == NULL) {
    return false;
  }
  if ((key.len > 0U && key.ptr == NULL) || (message.len > 0U && message.ptr == NULL)) {
    memset(out_mac, 0, FEMU_SHA256_DIGEST_BYTES);
    return false;
  }
  if (!femu_crypto_hmac_sha256_sizes_ok((uint64_t)key.len, (uint64_t)message.len)) {
    memset(out_mac, 0, FEMU_SHA256_DIGEST_BYTES);
    return false;
  }

  uint8_t k_pad[FEMU_SHA256_BLOCK_BYTES];
  memset(k_pad, 0, sizeof(k_pad));
  femu_sha256_ctx_t ctx;
  uint8_t key_mode = femu_crypto_hmac_key_mode(key.len, FEMU_SHA256_BLOCK_BYTES);
  if (key_mode == 2U) {
    femu_sha256_init(&ctx);
    femu_sha256_update(&ctx, key.ptr, key.len);
    if (!femu_sha256_final_ok(&ctx, k_pad)) {
      secure_zero_mem(k_pad, sizeof(k_pad));
      memset(out_mac, 0, FEMU_SHA256_DIGEST_BYTES);
      return false;
    }
  } else if (key_mode == 1U) {
    memcpy(k_pad, key.ptr, key.len);
  }

  uint8_t ipad[FEMU_SHA256_BLOCK_BYTES];
  uint8_t opad[FEMU_SHA256_BLOCK_BYTES];
  for (uint32_t i = 0U; i < FEMU_SHA256_BLOCK_BYTES; i++) {
    ipad[i] = (uint8_t)(k_pad[i] ^ 0x36U);
    opad[i] = (uint8_t)(k_pad[i] ^ 0x5CU);
  }

  uint8_t inner_hash[FEMU_SHA256_DIGEST_BYTES];
  femu_sha256_init(&ctx);
  femu_sha256_update(&ctx, ipad, sizeof(ipad));
  if (message.len > 0U) {
    femu_sha256_update(&ctx, message.ptr, message.len);
  }
  bool ok_in = femu_sha256_final_ok(&ctx, inner_hash);

  bool ok_out = false;
  if (ok_in) {
    femu_sha256_init(&ctx);
    femu_sha256_update(&ctx, opad, sizeof(opad));
    femu_sha256_update(&ctx, inner_hash, sizeof(inner_hash));
    ok_out = femu_sha256_final_ok(&ctx, out_mac);
  } else {
    memset(out_mac, 0, FEMU_SHA256_DIGEST_BYTES);
  }

  secure_zero_mem(k_pad, sizeof(k_pad));
  secure_zero_mem(ipad, sizeof(ipad));
  secure_zero_mem(opad, sizeof(opad));
  secure_zero_mem(inner_hash, sizeof(inner_hash));
  return ok_out;
}

void femu_hmac_sha256(femu_slice_t key,
                      femu_slice_t message,
                      uint8_t out_mac[FEMU_SHA256_DIGEST_BYTES]) {
  (void)femu_hmac_sha256_ok(key, message, out_mac);
}

bool femu_hmac_sha256_verify(femu_slice_t key,
                             femu_slice_t message,
                             const uint8_t expected_mac[FEMU_SHA256_DIGEST_BYTES]) {
  if (expected_mac == NULL) {
    return false;
  }
  uint8_t actual[FEMU_SHA256_DIGEST_BYTES];
  if (!femu_hmac_sha256_ok(key, message, actual)) {
    secure_zero_mem(actual, sizeof(actual));
    return false;
  }
  bool ok = FemuCrypto_ct_memeq(actual, (uint8_t *)(uintptr_t)expected_mac, FEMU_SHA256_DIGEST_BYTES);
  secure_zero_mem(actual, sizeof(actual));
  return ok;
}

/* --- Castagnoli CRC32C (`0x82F63B78` reflected) --- */

uint32_t femu_crc32c_update(uint32_t crc, const uint8_t *data, size_t len) {
  if (len == 0U || data == NULL) {
    return crc;
  }
  uint32_t state = ~crc;
  size_t pos = 0U;
#if defined(FEMU_HW_CRC32C_ARM64)
  while (len - pos >= 8U) {
    uint64_t w64 = 0ULL;
    memcpy(&w64, data + pos, 8U);
    state = __crc32cd(state, w64);
    pos += 8U;
  }
  while (pos < len) {
    state = __crc32cb(state, data[pos++]);
  }
#else
  while (pos < len) {
    state = femu_crc32c_byte_sw(state, data[pos++]);
  }
#endif
  return ~state;
}

uint32_t femu_crc32c(femu_slice_t data) {
  return femu_crc32c_update(0U, data.ptr, data.len);
}

/* --- IEEE 802.3 CRC-32 (`0xEDB88320` reflected), bitwise --- */

uint32_t femu_crc32_ieee(femu_slice_t data) {
  uint32_t state = 0xFFFFFFFFU;
  if (data.ptr == NULL) {
    return ~state;
  }
  for (size_t pos = 0U; pos < data.len; pos++) {
    state ^= (uint32_t)data.ptr[pos];
    for (uint32_t bit = 0U; bit < 8U; bit++) {
      state = (state >> 1U) ^ (0xEDB88320U & (0U - (state & 1U)));
    }
  }
  return ~state;
}

/* --- RFC 1321 MD5 (a checksum for the Rules `hashing.md5`; never a security primitive) --- */

static void md5_compress_block(uint32_t state[4], const uint8_t block[64]) {
  static const uint8_t k_shift[64] = {
      7U, 12U, 17U, 22U, 7U, 12U, 17U, 22U, 7U, 12U, 17U, 22U, 7U, 12U, 17U, 22U,
      5U, 9U,  14U, 20U, 5U, 9U,  14U, 20U, 5U, 9U,  14U, 20U, 5U, 9U,  14U, 20U,
      4U, 11U, 16U, 23U, 4U, 11U, 16U, 23U, 4U, 11U, 16U, 23U, 4U, 11U, 16U, 23U,
      6U, 10U, 15U, 21U, 6U, 10U, 15U, 21U, 6U, 10U, 15U, 21U, 6U, 10U, 15U, 21U};
  /* `floor(2^32 * abs(sin(i + 1)))` */
  static const uint32_t k_sine[64] = {
      0xd76aa478U, 0xe8c7b756U, 0x242070dbU, 0xc1bdceeeU, 0xf57c0fafU, 0x4787c62aU, 0xa8304613U,
      0xfd469501U, 0x698098d8U, 0x8b44f7afU, 0xffff5bb1U, 0x895cd7beU, 0x6b901122U, 0xfd987193U,
      0xa679438eU, 0x49b40821U, 0xf61e2562U, 0xc040b340U, 0x265e5a51U, 0xe9b6c7aaU, 0xd62f105dU,
      0x02441453U, 0xd8a1e681U, 0xe7d3fbc8U, 0x21e1cde6U, 0xc33707d6U, 0xf4d50d87U, 0x455a14edU,
      0xa9e3e905U, 0xfcefa3f8U, 0x676f02d9U, 0x8d2a4c8aU, 0xfffa3942U, 0x8771f681U, 0x6d9d6122U,
      0xfde5380cU, 0xa4beea44U, 0x4bdecfa9U, 0xf6bb4b60U, 0xbebfbc70U, 0x289b7ec6U, 0xeaa127faU,
      0xd4ef3085U, 0x04881d05U, 0xd9d4d039U, 0xe6db99e5U, 0x1fa27cf8U, 0xc4ac5665U, 0xf4292244U,
      0x432aff97U, 0xab9423a7U, 0xfc93a039U, 0x655b59c3U, 0x8f0ccc92U, 0xffeff47dU, 0x85845dd1U,
      0x6fa87e4fU, 0xfe2ce6e0U, 0xa3014314U, 0x4e0811a1U, 0xf7537e82U, 0xbd3af235U, 0x2ad7d2bbU,
      0xeb86d391U};
  uint32_t words[16];
  for (uint32_t i = 0U; i < 16U; i++) {
    words[i] = (uint32_t)block[i * 4U] | ((uint32_t)block[i * 4U + 1U] << 8U) |
               ((uint32_t)block[i * 4U + 2U] << 16U) | ((uint32_t)block[i * 4U + 3U] << 24U);
  }
  uint32_t a = state[0];
  uint32_t b = state[1];
  uint32_t c = state[2];
  uint32_t d = state[3];
  for (uint32_t i = 0U; i < 64U; i++) {
    uint32_t mix;
    uint32_t word_idx;
    if (i < 16U) {
      mix = (b & c) | (~b & d);
      word_idx = i;
    } else if (i < 32U) {
      mix = (d & b) | (~d & c);
      word_idx = (5U * i + 1U) % 16U;
    } else if (i < 48U) {
      mix = b ^ c ^ d;
      word_idx = (3U * i + 5U) % 16U;
    } else {
      mix = c ^ (b | ~d);
      word_idx = (7U * i) % 16U;
    }
    uint32_t rotated = md5_rotl32(a + mix + k_sine[i] + words[word_idx], (uint32_t)k_shift[i]);
    a = d;
    d = c;
    c = b;
    b += rotated;
  }
  state[0] += a;
  state[1] += b;
  state[2] += c;
  state[3] += d;
}

void femu_md5_init(femu_md5_ctx_t *ctx) {
  *ctx = (femu_md5_ctx_t){.state = {0x67452301U, 0xefcdab89U, 0x98badcfeU, 0x10325476U}};
}

void femu_md5_update(femu_md5_ctx_t *ctx, const uint8_t *data, size_t len) {
  size_t used = ctx->len % 64U;
  ctx->len += len;
  while (len) {
    if (femu_crypto_block_direct(used, len)) {
      md5_compress_block(ctx->state, data);
      data += 64U;
      len -= 64U;
      continue;
    }
    size_t n = femu_crypto_block_take(used, len);
    memcpy(ctx->block + used, data, n);
    used += n;
    data += n;
    len -= n;
    if (used == 64U) {
      md5_compress_block(ctx->state, ctx->block);
      used = 0;
    }
  }
}

void femu_md5_final(femu_md5_ctx_t *ctx, uint8_t out_digest[FEMU_MD5_DIGEST_BYTES]) {
  uint32_t *state = ctx->state;
  uint64_t len = ctx->len;
  /* The tail, the 0x80 marker and the 64-bit little-endian bit length take one block when
   * the tail is at most 55 bytes, two otherwise. */
  uint8_t tail[128];
  size_t rest = len % 64U;
  memset(tail, 0, sizeof(tail));
  if (rest > 0U) {
    memcpy(tail, ctx->block, rest);
  }
  tail[rest] = 0x80U;
  size_t tail_len = femu_crypto_md_tail_len(rest);
  uint64_t bit_len = (uint64_t)len * 8ULL;
  for (uint32_t i = 0U; i < 8U; i++) {
    tail[tail_len - 8U + i] = (uint8_t)(bit_len >> (8U * i));
  }
  md5_compress_block(state, tail);
  if (tail_len == 128U) {
    md5_compress_block(state, tail + 64U);
  }
  for (uint32_t i = 0U; i < 4U; i++) {
    out_digest[i * 4U] = (uint8_t)state[i];
    out_digest[i * 4U + 1U] = (uint8_t)(state[i] >> 8U);
    out_digest[i * 4U + 2U] = (uint8_t)(state[i] >> 16U);
    out_digest[i * 4U + 3U] = (uint8_t)(state[i] >> 24U);
  }
}

void femu_md5(femu_slice_t data, uint8_t out_digest[FEMU_MD5_DIGEST_BYTES]) {
  femu_md5_ctx_t ctx;
  femu_md5_init(&ctx);
  if (data.ptr) femu_md5_update(&ctx, data.ptr, data.len);
  femu_md5_final(&ctx, out_digest);
}

/* --- The TOTP Second Factor: FIPS 180-4 SHA-1, RFC 2104 HMAC-SHA1, RFC 4226 HOTP, RFC 4648 Base32 --- */

typedef struct {
  uint32_t state[5];
  uint8_t block[64];
  size_t block_len;
  uint64_t total_len;
} femu_sha1_ctx_t;

static void sha1_compress_block(uint32_t state[5], const uint8_t block[64]) {
  uint32_t w[80];
  for (uint32_t i = 0U; i < 16U; i++) {
    w[i] = ((uint32_t)block[i * 4U] << 24U) | ((uint32_t)block[i * 4U + 1U] << 16U) |
           ((uint32_t)block[i * 4U + 2U] << 8U) | (uint32_t)block[i * 4U + 3U];
  }
  for (uint32_t i = 16U; i < 80U; i++) {
    w[i] = sha1_rotl32(w[i - 3U] ^ w[i - 8U] ^ w[i - 14U] ^ w[i - 16U], 1U);
  }
  uint32_t a = state[0];
  uint32_t b = state[1];
  uint32_t c = state[2];
  uint32_t d = state[3];
  uint32_t e = state[4];
  for (uint32_t i = 0U; i < 80U; i++) {
    uint32_t f;
    uint32_t k;
    if (i < 20U) {
      f = (b & c) | (~b & d);
      k = 0x5A827999U;
    } else if (i < 40U) {
      f = b ^ c ^ d;
      k = 0x6ED9EBA1U;
    } else if (i < 60U) {
      f = (b & c) | (b & d) | (c & d);
      k = 0x8F1BBCDCU;
    } else {
      f = b ^ c ^ d;
      k = 0xCA62C1D6U;
    }
    uint32_t t = sha1_rotl32(a, 5U) + f + e + k + w[i];
    e = d;
    d = c;
    c = sha1_rotl32(b, 30U);
    b = a;
    a = t;
  }
  state[0] += a;
  state[1] += b;
  state[2] += c;
  state[3] += d;
  state[4] += e;
}

static void sha1_init(femu_sha1_ctx_t *ctx) {
  static const uint32_t k_iv[5] = {0x67452301U, 0xEFCDAB89U, 0x98BADCFEU, 0x10325476U, 0xC3D2E1F0U};
  memcpy(ctx->state, k_iv, sizeof(k_iv));
  ctx->block_len = 0U;
  ctx->total_len = 0U;
}

static void sha1_update(femu_sha1_ctx_t *ctx, const uint8_t *data, size_t len) {
  if (data == NULL) return;
  ctx->total_len += (uint64_t)len;
  size_t pos = 0U;
  while (pos < len) {
    size_t take = femu_crypto_block_take(ctx->block_len, len - pos);
    memcpy(ctx->block + ctx->block_len, data + pos, take);
    ctx->block_len += take;
    pos += take;
    if (ctx->block_len == 64U) {
      sha1_compress_block(ctx->state, ctx->block);
      ctx->block_len = 0U;
    }
  }
}

static void sha1_final(femu_sha1_ctx_t *ctx, uint8_t out[FEMU_SHA1_DIGEST_BYTES]) {
  uint64_t bit_len = ctx->total_len * 8ULL;
  uint8_t pad = 0x80U;
  sha1_update(ctx, &pad, 1U);
  uint8_t zero = 0U;
  while (ctx->block_len != 56U) sha1_update(ctx, &zero, 1U);
  uint8_t len_be[8];
  for (uint32_t i = 0U; i < 8U; i++) len_be[i] = (uint8_t)(bit_len >> (56U - 8U * i));
  sha1_update(ctx, len_be, 8U);
  for (uint32_t i = 0U; i < 5U; i++) {
    out[i * 4U] = (uint8_t)(ctx->state[i] >> 24U);
    out[i * 4U + 1U] = (uint8_t)(ctx->state[i] >> 16U);
    out[i * 4U + 2U] = (uint8_t)(ctx->state[i] >> 8U);
    out[i * 4U + 3U] = (uint8_t)ctx->state[i];
  }
}

void femu_sha1(femu_slice_t data, uint8_t out_digest[FEMU_SHA1_DIGEST_BYTES]) {
  femu_sha1_ctx_t ctx;
  sha1_init(&ctx);
  sha1_update(&ctx, data.ptr, data.ptr == NULL ? 0U : data.len);
  sha1_final(&ctx, out_digest);
}

void femu_hmac_sha1(femu_slice_t key, femu_slice_t msg, uint8_t out_mac[FEMU_SHA1_DIGEST_BYTES]) {
  uint8_t k0[64];
  memset(k0, 0, sizeof(k0));
  size_t key_len = key.ptr == NULL ? 0U : key.len;
  uint8_t key_mode = femu_crypto_hmac_key_mode(key_len, 64U);
  if (key_mode == 2U) {
    femu_sha1(key, k0);
  } else if (key_mode == 1U) {
    memcpy(k0, key.ptr, key_len);
  }
  uint8_t pad[64];
  uint8_t inner[FEMU_SHA1_DIGEST_BYTES];
  femu_sha1_ctx_t ctx;
  for (size_t i = 0U; i < 64U; i++) pad[i] = (uint8_t)(k0[i] ^ 0x36U);
  sha1_init(&ctx);
  sha1_update(&ctx, pad, 64U);
  sha1_update(&ctx, msg.ptr, msg.ptr == NULL ? 0U : msg.len);
  sha1_final(&ctx, inner);
  for (size_t i = 0U; i < 64U; i++) pad[i] = (uint8_t)(k0[i] ^ 0x5CU);
  sha1_init(&ctx);
  sha1_update(&ctx, pad, 64U);
  sha1_update(&ctx, inner, sizeof(inner));
  sha1_final(&ctx, out_mac);
  secure_zero_mem(k0, sizeof(k0));
  secure_zero_mem(pad, sizeof(pad));
}

uint32_t femu_hotp(femu_slice_t secret, uint64_t counter, unsigned digits) {
  uint8_t msg[8];
  for (uint32_t i = 0U; i < 8U; i++) msg[i] = (uint8_t)(counter >> (56U - 8U * i));
  uint8_t mac[FEMU_SHA1_DIGEST_BYTES];
  femu_hmac_sha1(secret, femu_slice_from_bytes(msg, sizeof(msg)), mac);
  uint32_t offset = (uint32_t)(mac[19] & 0x0FU);
  uint32_t binary = ((uint32_t)(mac[offset] & 0x7FU) << 24U) | ((uint32_t)mac[offset + 1U] << 16U) |
                    ((uint32_t)mac[offset + 2U] << 8U) | (uint32_t)mac[offset + 3U];
  uint32_t modulus = 1U;
  for (unsigned i = 0U; i < (digits > 9U ? 9U : digits); i++) modulus *= 10U;
  return binary % modulus;
}

femu_crypto_err_t femu_base32_encode(femu_slice_t raw, femu_arena_t *arena, femu_slice_t *out_b32) {
  static const char k_alphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  if (arena == NULL || out_b32 == NULL || (raw.len > 0U && raw.ptr == NULL)) return FEMU_CRYPTO_ERR_INVALID_INPUT;
  if (raw.len == 0U) {
    *out_b32 = femu_slice_from_bytes((const uint8_t *)"", 0U);
    return FEMU_CRYPTO_OK;
  }
  if (!femu_crypto_b32_fits((uint64_t)raw.len)) return FEMU_CRYPTO_ERR_OOM;
  size_t enc_len = ((raw.len + 4U) / 5U) * 8U;
  uint8_t *dst = (uint8_t *)femu_arena_alloc_aligned(arena, enc_len, 1U);
  if (dst == NULL) return FEMU_CRYPTO_ERR_OOM;
  size_t o = 0U;
  for (size_t i = 0U; i < raw.len; i += 5U) {
    uint8_t chunk[5] = {0U, 0U, 0U, 0U, 0U};
    size_t n = raw.len - i < 5U ? raw.len - i : 5U;
    memcpy(chunk, raw.ptr + i, n);
    uint64_t bits = ((uint64_t)chunk[0] << 32U) | ((uint64_t)chunk[1] << 24U) | ((uint64_t)chunk[2] << 16U) |
                    ((uint64_t)chunk[3] << 8U) | (uint64_t)chunk[4];
    size_t symbols = femu_crypto_b32_symbols(n);
    for (size_t s = 0U; s < symbols; s++) dst[o++] = (uint8_t)k_alphabet[(bits >> (35U - 5U * s)) & 0x1FU];
    for (size_t s = symbols; s < 8U; s++) dst[o++] = (uint8_t)'=';
  }
  *out_b32 = femu_slice_from_bytes(dst, enc_len);
  return FEMU_CRYPTO_OK;
}

bool femu_base32_decode(femu_slice_t b32, uint8_t *out, size_t cap, size_t *out_len) {
  if (out_len == NULL || (b32.len > 0U && b32.ptr == NULL)) return false;
  size_t len = b32.len == 0U ? 0U : femu_crypto_trim_end(b32.ptr, b32.len, (uint8_t)'=');
  uint64_t acc = 0U;
  unsigned bits = 0U;
  size_t o = 0U;
  for (size_t i = 0U; i < len; i++) {
    uint8_t ch = b32.ptr[i];
    uint32_t v = femu_crypto_b32_value(ch);
    if (v == 32U) return false;
    acc = (acc << 5U) | v;
    bits += 5U;
    if (bits >= 8U) {
      bits -= 8U;
      if (o >= cap || out == NULL) return false;
      out[o++] = (uint8_t)(acc >> bits);
      acc &= (1ULL << bits) - 1ULL;
    }
  }
  *out_len = o;
  return true;
}

/* --- Zero-Copy Arena JWT (`HS256` & Emulator `"none"`) --- */

femu_crypto_err_t femu_jwt_encode_hs256(femu_slice_t payload_json,
                                        femu_slice_t secret,
                                        femu_arena_t *arena,
                                        femu_slice_t *out_token) {
  if (arena == NULL || out_token == NULL || (payload_json.len > 0U && payload_json.ptr == NULL) ||
      secret.ptr == NULL || !femu_crypto_hs256_secret_ok(secret.len)) {
    return FEMU_CRYPTO_ERR_INVALID_INPUT;
  }
  /* Fixed base64url("{\"alg\":\"HS256\",\"typ\":\"JWT\"}") = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9" */
  static const char kHdrB64[] = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9";
  const size_t hdr_len = sizeof(kHdrB64) - 1U;
  _Static_assert(sizeof(kHdrB64) - 1U == 36U, "femu_crypto_jwt_token_fits counts a 36-byte header");

  femu_slice_t pay_b64;
  femu_crypto_err_t err = femu_base64url_encode(payload_json, arena, &pay_b64);
  if (err != FEMU_CRYPTO_OK) {
    return err;
  }

  /* Signing input: `<hdr>.<pay>` (`hdr_len + 1 + pay_b64.len`), followed by `.<sig_b64>` (43 chars) */
  if (!femu_crypto_jwt_token_fits((uint64_t)pay_b64.len)) {
    return FEMU_CRYPTO_ERR_OOM;
  }
  size_t signing_len = hdr_len + 1U + pay_b64.len;
  size_t total_len = signing_len + 1U + 43U;
  uint8_t *tok = (uint8_t *)femu_arena_alloc_aligned(arena, total_len, 1U);
  if (tok == NULL) {
    return FEMU_CRYPTO_ERR_OOM;
  }
  memcpy(tok, kHdrB64, hdr_len);
  tok[hdr_len] = '.';
  if (pay_b64.len > 0U) {
    memcpy(tok + hdr_len + 1U, pay_b64.ptr, pay_b64.len);
  }

  uint8_t mac[FEMU_SHA256_DIGEST_BYTES];
  if (!femu_hmac_sha256_ok(secret, femu_slice_from_bytes(tok, signing_len), mac)) {
    secure_zero_mem(mac, sizeof(mac));
    return FEMU_CRYPTO_ERR_INVALID_INPUT;
  }
  femu_slice_t sig_b64;
  err = femu_base64url_encode(femu_slice_from_bytes(mac, sizeof(mac)), arena, &sig_b64);
  secure_zero_mem(mac, sizeof(mac));
  if (err != FEMU_CRYPTO_OK) {
    return err;
  }
  tok[signing_len] = '.';
  memcpy(tok + signing_len + 1U, sig_b64.ptr, sig_b64.len);
  *out_token = femu_slice_from_bytes(tok, signing_len + 1U + sig_b64.len);
  return FEMU_CRYPTO_OK;
}

femu_crypto_err_t femu_jwt_decode_and_verify(femu_slice_t token,
                                             femu_slice_t secret,
                                             bool allow_alg_none,
                                             femu_arena_t *arena,
                                             femu_jwt_verified_t *out_verified) {
  if (out_verified != NULL) {
    memset(out_verified, 0, sizeof(*out_verified));
  }
  if (arena == NULL || out_verified == NULL || token.ptr == NULL ||
      (secret.len > 0U && secret.ptr == NULL)) {
    return FEMU_CRYPTO_ERR_INVALID_INPUT;
  }

  /* Exactly two '.' separators, a non-empty header and a non-empty payload. */
  size_t dot1 = 0U, dot2 = 0U;
  if (!femu_crypto_jwt_split(token.ptr, token.len, &dot1, &dot2)) {
    return FEMU_CRYPTO_ERR_MALFORMED_JWT;
  }

  femu_slice_t hdr_b64 = femu_slice_from_bytes(token.ptr, dot1);
  femu_slice_t pay_b64 = femu_slice_from_bytes(token.ptr + dot1 + 1U, dot2 - dot1 - 1U);
  femu_slice_t sig_b64 = femu_slice_from_bytes(token.ptr + dot2 + 1U, token.len - dot2 - 1U);

  femu_slice_t hdr_raw, pay_raw;
  /* The parts are read as the reference's jwt.rs base64url_decode reads them: unused trailing bits may be set
   * (RFC 4648 3.5 lets a decoder accept them; the MAC covers the encoded text, not the decoded bytes). */
  femu_crypto_err_t berr = femu_base64url_decode_ex(hdr_b64, false, arena, &hdr_raw);
  if (berr != FEMU_CRYPTO_OK) {
    return (femu_crypto_err_t)femu_crypto_jwt_part_error(berr == FEMU_CRYPTO_ERR_OOM);
  }
  berr = femu_base64url_decode_ex(pay_b64, false, arena, &pay_raw);
  if (berr != FEMU_CRYPTO_OK) {
    return (femu_crypto_err_t)femu_crypto_jwt_part_error(berr == FEMU_CRYPTO_ERR_OOM);
  }

  femu_json_val_t hdr_obj, pay_obj;
  femu_json_err_t jerr = femu_json_parse(hdr_raw, arena, &hdr_obj);
  if (jerr != FEMU_JSON_OK) {
    return (femu_crypto_err_t)femu_crypto_jwt_part_error(jerr == FEMU_JSON_ERR_OOM);
  }
  if (hdr_obj.kind != FEMU_JSON_OBJECT) {
    return FEMU_CRYPTO_ERR_MALFORMED_JWT;
  }
  jerr = femu_json_parse(pay_raw, arena, &pay_obj);
  if (jerr != FEMU_JSON_OK) {
    return (femu_crypto_err_t)femu_crypto_jwt_part_error(jerr == FEMU_JSON_ERR_OOM);
  }
  if (pay_obj.kind != FEMU_JSON_OBJECT) {
    return FEMU_CRYPTO_ERR_MALFORMED_JWT;
  }

  /* RFC 7515 §4.1.11: reject malformed `"crit"` and fail closed on any unrecognized critical extension */
  const femu_json_val_t *crit_v = femu_json_object_get(&hdr_obj, femu_slice_from_cstr("crit"));
  if (crit_v != NULL) {
    if (crit_v->kind != FEMU_JSON_ARRAY || crit_v->u.array_val.count == 0U) {
      return FEMU_CRYPTO_ERR_MALFORMED_JWT;
    }
    for (size_t i = 0U; i < crit_v->u.array_val.count; i++) {
      const femu_json_val_t *item = &crit_v->u.array_val.items[i];
      if (item->kind != FEMU_JSON_STRING || item->u.str_val.len == 0U) {
        return FEMU_CRYPTO_ERR_MALFORMED_JWT;
      }
    }
    return FEMU_CRYPTO_ERR_UNSUPPORTED_ALG;
  }

  const femu_json_val_t *alg_v = femu_json_object_get(&hdr_obj, femu_slice_from_cstr("alg"));
  if (alg_v == NULL || alg_v->kind != FEMU_JSON_STRING) {
    return FEMU_CRYPTO_ERR_MALFORMED_JWT;
  }
  femu_slice_t alg = alg_v->u.str_val;
  uint8_t alg_code = femu_crypto_jwt_alg(alg.ptr, alg.len);

  if (alg_code == 1U) {
    if (secret.ptr == NULL || !femu_crypto_hs256_secret_ok(secret.len)) {
      return FEMU_CRYPTO_ERR_INVALID_INPUT;
    }
    femu_slice_t sig_raw;
    berr = femu_base64url_decode_ex(sig_b64, false, arena, &sig_raw);
    if (berr != FEMU_CRYPTO_OK) {
      return (femu_crypto_err_t)femu_crypto_jwt_part_error(berr == FEMU_CRYPTO_ERR_OOM);
    }
    if (sig_raw.len != FEMU_SHA256_DIGEST_BYTES) {
      return FEMU_CRYPTO_ERR_SIGNATURE_MISMATCH;
    }
    femu_slice_t signing_input = femu_slice_from_bytes(token.ptr, dot2);
    if (!femu_hmac_sha256_verify(secret, signing_input, sig_raw.ptr)) {
      return FEMU_CRYPTO_ERR_SIGNATURE_MISMATCH;
    }
    out_verified->alg = alg;
    out_verified->header = hdr_obj;
    out_verified->payload = pay_obj;
    return FEMU_CRYPTO_OK;
  }

  if (alg_code == 2U) {
    /* RFC 7519 §6.1 & `jwt.rs:89-95`: unsecured JWT is rejected unless `allow_alg_none` is true,
       AND MUST carry an empty signature segment (`header.payload.`). */
    uint32_t verdict = femu_crypto_jwt_none_verdict(allow_alg_none, sig_b64.len);
    if (verdict != 0U) return (femu_crypto_err_t)verdict;
    out_verified->alg = alg;
    out_verified->header = hdr_obj;
    out_verified->payload = pay_obj;
    return FEMU_CRYPTO_OK;
  }

  return FEMU_CRYPTO_ERR_UNSUPPORTED_ALG;
}

/* --- Operating-System CSPRNG --- */

/* A test build can make the n-th draw from now, and every one after it, fail as an unreadable source fails
 * (`femu_crypto_debug_fail_random`; 0 switches it off). No other build has the switch. */
#ifdef FEMU_TEST_ALLOC_COUNTERS
#include <stdatomic.h>

/* The App Check key worker can draw entropy while the reactor is also running. */
static atomic_size_t g_random_fail_in;
static atomic_size_t g_random_draws;
void femu_crypto_debug_fail_random(size_t nth) {
  atomic_store_explicit(&g_random_fail_in, nth, memory_order_relaxed);
}
size_t femu_crypto_debug_random_draws(void) {
  return atomic_load_explicit(&g_random_draws, memory_order_relaxed);
}
#endif

bool femu_crypto_random_bytes(uint8_t *out, size_t len) {
  if (out == NULL) return len == 0U;
#ifdef FEMU_TEST_ALLOC_COUNTERS
  atomic_fetch_add_explicit(&g_random_draws, 1U, memory_order_relaxed);
  size_t remaining = atomic_load_explicit(&g_random_fail_in, memory_order_relaxed);
  while (remaining > 1U &&
         !atomic_compare_exchange_weak_explicit(&g_random_fail_in, &remaining, remaining - 1U,
                                                memory_order_relaxed, memory_order_relaxed)) {}
  if (remaining == 1U) {
    secure_zero_mem(out, len);
    return false;
  }
#endif
#if defined(_WIN32)
  return femu_win_random(out, len);
#elif defined(__APPLE__) || defined(__FreeBSD__) || defined(__OpenBSD__) || defined(__NetBSD__)
  arc4random_buf(out, len);
  return true;
#else
  int fd;
  do {
    fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
  } while (fd < 0 && errno == EINTR);
  if (fd < 0) return false;
  size_t got = 0U;
  while (got < len) {
    ssize_t r = read(fd, out + got, len - got);
    uint8_t step = femu_crypto_read_step((int64_t)r, r < 0 && errno == EINTR);
    if (step == 0U) continue; /* a signal arrived before any byte: read again */
    if (step == 1U) {
      close(fd);
      secure_zero_mem(out, len);
      return false;
    }
    got += (size_t)r;
  }
  close(fd);
  return true;
#endif
}

/* --- RSA, RSASSA-PKCS1-v1_5 / SHA-256 (RFC 8017) ---
 * Fixed-width little-endian 64-bit limbs and Montgomery multiplication (CIOS). The same arithmetic serves
 * public verification through 8192 bits, RSA-2048 signing and 1024-bit prime candidates. */

typedef unsigned __int128 rsa_u128_t;

#define RSA_MAX_LIMBS       (FEMU_RSA_MAX_BYTES / 8U)
#define RSA_PRIME_LIMBS     (FEMU_RSA2048_LIMBS / 2U)
#define RSA_PUBLIC_EXPONENT 65537ULL
#define RSA_MR_ROUNDS       12U
#define RSA_SIEVE_LIMIT     2048U

typedef struct {
  size_t k;
  uint64_t n[RSA_MAX_LIMBS];
  uint64_t rr[RSA_MAX_LIMBS];  /* R^2 mod n, R = 2^(64k) */
  uint64_t one[RSA_MAX_LIMBS]; /* R mod n */
  uint64_t n0inv;              /* -n^-1 mod 2^64 */
} rsa_mont_t;

/* r = a - b; returns the borrow (0 or 1). */
static uint64_t rsa_sub(uint64_t *r, const uint64_t *a, const uint64_t *b, size_t k) {
  uint64_t borrow = 0ULL;
  for (size_t i = 0U; i < k; i++) {
    uint64_t d = a[i] - b[i];
    uint64_t b1 = (uint64_t)(a[i] < b[i]);
    uint64_t d2 = d - borrow;
    uint64_t b2 = (uint64_t)(d < borrow);
    r[i] = d2;
    borrow = b1 | b2;
  }
  return borrow;
}

/* r = mask ? a : b, for `mask` all ones or all zeroes; no branch on `mask`. */


/* a = 2a mod n, for a < n. */
static void rsa_mod_double(uint64_t *a, const uint64_t *n, size_t k) {
  uint64_t top = a[k - 1U] >> 63U;
  for (size_t i = k; i-- > 1U;) {
    a[i] = (a[i] << 1U) | (a[i - 1U] >> 63U);
  }
  a[0] <<= 1U;
  uint64_t reduced[RSA_MAX_LIMBS];
  uint64_t borrow = rsa_sub(reduced, a, n, k);
  uint64_t mask = 0ULL - (top | (1ULL - borrow));
  rsa_select_into(a, reduced, mask, k);
}

/* `n` must be odd and greater than one. */
static void rsa_mont_init(rsa_mont_t *m, const uint64_t *n, size_t k) {
  m->k = k;
  memset(m->n, 0, sizeof(m->n));
  memcpy(m->n, n, k * sizeof(uint64_t));
  uint64_t x = n[0]; /* n * n == 1 (mod 8); each Newton step doubles the correct low bits */
  for (uint32_t i = 0U; i < 6U; i++) {
    x *= 2ULL - n[0] * x;
  }
  m->n0inv = 0ULL - x;
  memset(m->one, 0, sizeof(m->one));
  m->one[0] = 1ULL;
  for (size_t i = 0U; i < 64U * k; i++) {
    rsa_mod_double(m->one, m->n, k);
  }
  memcpy(m->rr, m->one, sizeof(m->rr));
  for (size_t i = 0U; i < 64U * k; i++) {
    rsa_mod_double(m->rr, m->n, k);
  }
}

/* r = a * b * R^-1 mod n, for a, b < n. `r` may alias `a` or `b`. */
static void rsa_mont_mul(const rsa_mont_t *m, uint64_t *r, const uint64_t *a, const uint64_t *b) {
  size_t k = m->k;
  uint64_t t[RSA_MAX_LIMBS + 2U];
  memset(t, 0, sizeof(t));
  for (size_t i = 0U; i < k; i++) {
    uint64_t carry = 0ULL;
    for (size_t j = 0U; j < k; j++) {
      rsa_u128_t acc = (rsa_u128_t)a[j] * b[i] + t[j] + carry;
      t[j] = (uint64_t)acc;
      carry = (uint64_t)(acc >> 64U);
    }
    rsa_u128_t top = (rsa_u128_t)t[k] + carry;
    t[k] = (uint64_t)top;
    t[k + 1U] = (uint64_t)(top >> 64U);

    uint64_t q = t[0] * m->n0inv;
    rsa_u128_t acc = (rsa_u128_t)q * m->n[0] + t[0];
    carry = (uint64_t)(acc >> 64U);
    for (size_t j = 1U; j < k; j++) {
      acc = (rsa_u128_t)q * m->n[j] + t[j] + carry;
      t[j - 1U] = (uint64_t)acc;
      carry = (uint64_t)(acc >> 64U);
    }
    top = (rsa_u128_t)t[k] + carry;
    t[k - 1U] = (uint64_t)top;
    t[k] = t[k + 1U] + (uint64_t)(top >> 64U);
  }
  uint64_t reduced[RSA_MAX_LIMBS];
  uint64_t borrow = rsa_sub(reduced, t, m->n, k);
  uint64_t mask = 0ULL - (t[k] | (1ULL - borrow));
  rsa_select_into(t, reduced, mask, k);
  memcpy(r, t, k * sizeof(uint64_t));
  secure_zero_mem(t, sizeof(t));
  secure_zero_mem(reduced, sizeof(reduced));
}

/* out_mont = base^exp * R mod n (Montgomery form), for base < n. One squaring and one multiplication per
 * exponent bit, whatever the bit is. */
static void rsa_mont_pow(const rsa_mont_t *m,
                         uint64_t *out_mont,
                         const uint64_t *base,
                         const uint64_t *exp,
                         size_t exp_bits) {
  size_t k = m->k;
  uint64_t base_mont[RSA_MAX_LIMBS];
  uint64_t acc[RSA_MAX_LIMBS];
  uint64_t product[RSA_MAX_LIMBS];
  rsa_mont_mul(m, base_mont, base, m->rr);
  memcpy(acc, m->one, k * sizeof(uint64_t));
  for (size_t bit = exp_bits; bit-- > 0U;) {
    rsa_mont_mul(m, acc, acc, acc);
    rsa_mont_mul(m, product, acc, base_mont);
    uint64_t mask = 0ULL - ((exp[bit / 64U] >> (bit % 64U)) & 1ULL);
    rsa_select_into(acc, product, mask, k);
  }
  memcpy(out_mont, acc, k * sizeof(uint64_t));
  secure_zero_mem(base_mont, sizeof(base_mont));
  secure_zero_mem(acc, sizeof(acc));
  secure_zero_mem(product, sizeof(product));
}

/* out = base^exp mod n. */
static void rsa_mod_pow(const rsa_mont_t *m,
                        uint64_t *out,
                        const uint64_t *base,
                        const uint64_t *exp,
                        size_t exp_bits) {
  uint64_t unit[RSA_MAX_LIMBS];
  memset(unit, 0, sizeof(unit));
  unit[0] = 1ULL;
  rsa_mont_pow(m, out, base, exp, exp_bits);
  rsa_mont_mul(m, out, out, unit);
}

static void rsa_limbs_from_be(uint64_t *limbs, size_t k, const uint8_t *be) {
  for (size_t i = 0U; i < k; i++) {
    uint64_t v = 0ULL;
    const uint8_t *p = be + (k - 1U - i) * 8U;
    for (size_t b = 0U; b < 8U; b++) {
      v = (v << 8U) | (uint64_t)p[b];
    }
    limbs[i] = v;
  }
}

static void rsa_limbs_to_be(const uint64_t *limbs, size_t k, uint8_t *be) {
  for (size_t i = 0U; i < k; i++) {
    uint64_t v = limbs[i];
    uint8_t *p = be + (k - 1U - i) * 8U;
    for (size_t b = 8U; b-- > 0U;) {
      p[b] = (uint8_t)v;
      v >>= 8U;
    }
  }
}

static uint64_t rsa_mod_small(const uint64_t *a, size_t k, uint64_t divisor) {
  rsa_u128_t rem = 0U;
  for (size_t i = k; i-- > 0U;) {
    rem = ((rem << 64U) | a[i]) % divisor;
  }
  return (uint64_t)rem;
}

/* EMSA-PKCS1-v1_5 (RFC 8017 section 9.2) of SHA-256(`message`) for a modulus of len bytes. */
static void rsa_emsa_pkcs1_sha256(femu_slice_t message, uint8_t *em, size_t len) {
  static const uint8_t k_digest_info[19] = {0x30U, 0x31U, 0x30U, 0x0DU, 0x06U, 0x09U, 0x60U, 0x86U, 0x48U, 0x01U,
                                            0x65U, 0x03U, 0x04U, 0x02U, 0x01U, 0x05U, 0x00U, 0x04U, 0x20U};
  size_t pad_end = len - sizeof(k_digest_info) - FEMU_SHA256_DIGEST_BYTES - 1U;
  em[0] = 0x00U;
  em[1] = 0x01U;
  memset(em + 2U, 0xFF, pad_end - 2U);
  em[pad_end] = 0x00U;
  memcpy(em + pad_end + 1U, k_digest_info, sizeof(k_digest_info));
  femu_sha256(message, em + pad_end + 1U + sizeof(k_digest_info));
}

/* Only public exponents may control the multiplication schedule. */
static void rsa_public_pow(const rsa_mont_t *m, uint64_t *out, const uint64_t *base,
                           const uint64_t *exp, size_t bits) {
  uint64_t base_mont[RSA_MAX_LIMBS];
  uint64_t unit[RSA_MAX_LIMBS] = {1ULL};
  rsa_mont_mul(m, base_mont, base, m->rr);
  while (bits > 0U && ((exp[(bits - 1U) / 64U] >> ((bits - 1U) % 64U)) & 1ULL) == 0ULL) bits--;
  memcpy(out, m->one, m->k * sizeof(*out));
  for (size_t bit = bits; bit-- > 0U;) {
    rsa_mont_mul(m, out, out, out);
    if (((exp[bit / 64U] >> (bit % 64U)) & 1ULL) != 0ULL) rsa_mont_mul(m, out, out, base_mont);
  }
  rsa_mont_mul(m, out, out, unit);
}

static bool rsa_public_check(const rsa_mont_t *m, const uint64_t *sig, const uint8_t em[FEMU_RSA2048_BYTES]) {
  uint64_t exp[1] = {RSA_PUBLIC_EXPONENT};
  uint64_t opened[FEMU_RSA2048_LIMBS];
  uint8_t opened_be[FEMU_RSA2048_BYTES];
  rsa_public_pow(m, opened, sig, exp, 17U);
  rsa_limbs_to_be(opened, FEMU_RSA2048_LIMBS, opened_be);
  return femu_ct_slice_eq(femu_slice_from_bytes(opened_be, FEMU_RSA2048_BYTES),
                          femu_slice_from_bytes(em, FEMU_RSA2048_BYTES));
}

bool femu_rsa_public_key_valid(femu_slice_t n, femu_slice_t e) {
  return n.ptr != NULL && n.len >= FEMU_RSA2048_BYTES && n.len <= FEMU_RSA_MAX_BYTES &&
         n.ptr[0] != 0U && (n.len > FEMU_RSA2048_BYTES || n.ptr[0] >= 0x80U) &&
         (n.ptr[n.len - 1U] & 1U) != 0U && e.ptr != NULL && e.len > 0U && e.len <= n.len &&
         e.ptr[0] != 0U && (e.len > 1U || e.ptr[0] >= 3U) && (e.ptr[e.len - 1U] & 1U) != 0U &&
         (e.len < n.len || memcmp(e.ptr, n.ptr, n.len) < 0);
}

/* The caller bounds bytes.len by 8*k. Zero extension includes the unused high bytes of a partial limb. */
static void rsa_import(uint64_t *out, size_t k, femu_slice_t bytes) {
  memset(out, 0, k * sizeof(*out));
  for (size_t i = 0U; i < bytes.len; i++) {
    out[i / 8U] |= (uint64_t)bytes.ptr[bytes.len - 1U - i] << (8U * (i % 8U));
  }
}

bool femu_rsa_verify_pkcs1_sha256(femu_slice_t n, femu_slice_t e, femu_slice_t message, femu_slice_t signature) {
  if (!femu_rsa_public_key_valid(n, e) || signature.ptr == NULL || signature.len != n.len ||
      (message.ptr == NULL && message.len != 0U) || memcmp(signature.ptr, n.ptr, n.len) >= 0) return false;
  size_t k = (n.len + 7U) / 8U;
  uint64_t modulus[RSA_MAX_LIMBS], sig[RSA_MAX_LIMBS], exp[RSA_MAX_LIMBS], opened[RSA_MAX_LIMBS];
  rsa_import(modulus, k, n);
  rsa_import(sig, k, signature);
  rsa_import(exp, k, e);
  rsa_mont_t m;
  rsa_mont_init(&m, modulus, k);
  rsa_public_pow(&m, opened, sig, exp, 8U * e.len);

  uint8_t em[FEMU_RSA_MAX_BYTES];
  rsa_emsa_pkcs1_sha256(message, em, n.len);
  uint64_t expected[RSA_MAX_LIMBS];
  rsa_import(expected, k, femu_slice_from_bytes(em, n.len));
  return rsa_limbs_equal(opened, expected, k);
}

bool femu_rsa2048_verify_pkcs1_sha256(const uint8_t n_be[FEMU_RSA2048_BYTES],
                                      femu_slice_t message,
                                      femu_slice_t signature) {
  static const uint8_t exponent[] = {1U, 0U, 1U};
  return femu_rsa_verify_pkcs1_sha256(femu_slice_from_bytes(n_be, FEMU_RSA2048_BYTES),
                                      femu_slice_from_bytes(exponent, sizeof(exponent)), message, signature);
}

bool femu_rsa2048_sign_pkcs1_sha256(const femu_rsa2048_key_t *key,
                                    femu_slice_t message,
                                    uint8_t out_sig[FEMU_RSA2048_BYTES]) {
  if (key == NULL || out_sig == NULL) return false;
  if ((key->n[FEMU_RSA2048_LIMBS - 1U] >> 63U) == 0ULL || (key->n[0] & 1ULL) == 0ULL) return false;
  uint8_t em[FEMU_RSA2048_BYTES];
  uint64_t em_limbs[FEMU_RSA2048_LIMBS];
  uint64_t sig[FEMU_RSA2048_LIMBS];
  rsa_emsa_pkcs1_sha256(message, em, sizeof(em));
  rsa_limbs_from_be(em_limbs, FEMU_RSA2048_LIMBS, em);
  rsa_mont_t m;
  rsa_mont_init(&m, key->n, FEMU_RSA2048_LIMBS);
  rsa_mod_pow(&m, sig, em_limbs, key->d, 64U * FEMU_RSA2048_LIMBS);
  /* Never release a signature the public key does not open (a miscomputed one could expose the key). */
  bool ok = rsa_public_check(&m, sig, em);
  if (ok) {
    rsa_limbs_to_be(sig, FEMU_RSA2048_LIMBS, out_sig);
  } else {
    memset(out_sig, 0, FEMU_RSA2048_BYTES);
  }
  secure_zero_mem(sig, sizeof(sig));
  return ok;
}

void femu_rsa2048_public_modulus(const femu_rsa2048_key_t *key, uint8_t out_n_be[FEMU_RSA2048_BYTES]) {
  rsa_limbs_to_be(key->n, FEMU_RSA2048_LIMBS, out_n_be);
}

void femu_rsa2048_wipe(femu_rsa2048_key_t *key) {
  if (key != NULL) secure_zero_mem(key, sizeof(*key));
}

/* Miller-Rabin with random bases, for an odd `p` whose top bit is set. `false` also when the CSPRNG fails. */
static bool rsa_is_probable_prime(const uint64_t p[RSA_PRIME_LIMBS]) {
  const size_t k = RSA_PRIME_LIMBS;
  rsa_mont_t m;
  rsa_mont_init(&m, p, k);
  uint64_t minus_one[FEMU_RSA2048_LIMBS];
  (void)rsa_sub(minus_one, m.n, m.one, k); /* (p - 1) * R mod p */

  /* p - 1 = 2^s * odd */
  uint64_t odd[RSA_PRIME_LIMBS];
  memcpy(odd, p, sizeof(odd));
  odd[0] &= ~1ULL;
  size_t s = 0U;
  // tmt:ignore[comparison-negation] then a Fermat test; a composite passes 12 random bases with negligible probability
  while ((odd[0] & 1ULL) == 0ULL) {
    for (size_t i = 0U; i + 1U < k; i++) {
      odd[i] = (odd[i] >> 1U) | (odd[i + 1U] << 63U);
    }
    odd[k - 1U] >>= 1U;
    s++;
  }

  bool prime = true;
  for (uint32_t round = 0U; round < RSA_MR_ROUNDS && prime; round++) {
    uint8_t raw[RSA_PRIME_LIMBS * 8U];
    uint64_t base[RSA_PRIME_LIMBS];
    if (!femu_crypto_random_bytes(raw, sizeof(raw))) {
      prime = false;
      break;
    }
    rsa_limbs_from_be(base, k, raw);
    base[k - 1U] &= (UINT64_MAX >> 1U); /* below 2^1023, hence below p */
    // tmt:ignore[comparison-boundary] a random 1023-bit base below 3 has probability 2^-1021, and base 2 is valid anyway
    bool tiny = base[0] < 2ULL;
    // tmt:ignore[comparison-boundary] a random 1023-bit base below 3 has probability 2^-1021, and base 2 is valid anyway
    for (size_t i = 1U; i < k && tiny; i++) {
      tiny = base[i] == 0ULL;
    }
    if (tiny) base[0] = 2ULL;

    uint64_t x[FEMU_RSA2048_LIMBS];
    rsa_mont_pow(&m, x, base, odd, 64U * k);
    if (rsa_limbs_equal(x, m.one, k) || rsa_limbs_equal(x, minus_one, k)) continue;
    bool witness_of_compositeness = true;
    for (size_t i = 1U; i < s; i++) {
      rsa_mont_mul(&m, x, x, x);
      if (rsa_limbs_equal(x, minus_one, k)) {
        witness_of_compositeness = false;
        break;
      }
    }
    if (witness_of_compositeness) prime = false;
    secure_zero_mem(x, sizeof(x));
    secure_zero_mem(base, sizeof(base));
    secure_zero_mem(raw, sizeof(raw));
  }
  secure_zero_mem(&m, sizeof(m));
  secure_zero_mem(odd, sizeof(odd));
  secure_zero_mem(minus_one, sizeof(minus_one));
  return prime;
}

/* A random 1024-bit prime with its two top bits set (so that a product of two has exactly 2048 bits) and
 * with p - 1 coprime to the public exponent. */
/* Emulator-only stream matching rand_core seed_from_u64 and ChaCha20Rng. Never use for production secrets. */
typedef struct {
  uint32_t key[8];
  uint64_t counter;
} rsa_seed_stream_t;

static void rsa_seed_init(rsa_seed_stream_t *stream, uint64_t seed) {
  stream->counter = 0;
  for (unsigned i = 0; i < 8; ++i) {
    seed = seed * UINT64_C(6364136223846793005) + UINT64_C(11634580027462260723);
    uint32_t x = (uint32_t)(((seed >> 18) ^ seed) >> 27);
    unsigned r = (unsigned)(seed >> 59);
    stream->key[i] = (x >> r) | (x << ((32U - r) & 31U));
  }
}

static void rsa_seed_block(rsa_seed_stream_t *stream, uint8_t out[64]) {
  uint32_t base[16] = {0x61707865U, 0x3320646eU, 0x79622d32U, 0x6b206574U};
  memcpy(base + 4, stream->key, sizeof(stream->key));
  base[12] = (uint32_t)stream->counter;
  base[13] = (uint32_t)(stream->counter >> 32);
  ++stream->counter;
  uint32_t x[16];
  memcpy(x, base, sizeof(x));
  for (unsigned round = 0; round < 10; ++round) {
    for (unsigned i = 0; i < 4; ++i)
      rsa_quarter(&x[i], &x[4+i], &x[8+i], &x[12+i]);
    for (unsigned i = 0; i < 4; ++i)
      rsa_quarter(&x[i], &x[4+(i+1)%4], &x[8+(i+2)%4], &x[12+(i+3)%4]);
  }
  for (unsigned i = 0; i < 16; ++i)
    for (unsigned j = 0; j < 4; ++j)
      out[4*i+j] = (uint8_t)((x[i] + base[i]) >> (8*j));
  secure_zero_mem(x, sizeof(x));
  secure_zero_mem(base, sizeof(base));
}

/* num-bigint-dig tests just the first odd candidate coprime to the primes through 53 per draw. */
static bool rsa_seed_adjust(uint64_t *p) {
  /* 16294579238595022365 is the product of the odd primes from 3 to 53. */
  uint64_t rem = rsa_mod_small(p, RSA_PRIME_LIMBS, UINT64_C(16294579238595022365));
  for (unsigned delta = 0; delta < (1U << 20); delta += 2) {
    if (!femu_crypto_small_prime_free(rem + delta)) continue;
    uint64_t carry = delta;
    for (size_t i = 0; i < RSA_PRIME_LIMBS && carry; ++i) {
      p[i] += carry;
      carry = p[i] < carry;
    }
    return !carry;
  }
  return false;
}

static bool rsa_generate_prime(uint64_t p[RSA_PRIME_LIMBS], rsa_seed_stream_t *stream, bool (*cancel)(const void *), const void *ctx) {
  uint8_t composite[RSA_SIEVE_LIMIT];
  memset(composite, 0, sizeof(composite));
  // tmt:ignore[comparison-boundary] 45^2 < 2047..2049 < 46^2; an unsieved table only adds composite trial divisors
  for (uint32_t i = 2U; i * i < RSA_SIEVE_LIMIT; i++) {
    if (composite[i]) continue;
    for (uint32_t j = i * i; j < RSA_SIEVE_LIMIT; j += i) {
      composite[j] = 1U;
    }
  }
  for (uint32_t attempt = 0U; attempt < 100000U; attempt++) {
    if (cancel != NULL && cancel(ctx)) return false;
    uint8_t raw[RSA_PRIME_LIMBS * 8U];
    if (stream) {
      rsa_seed_block(stream, raw);
      rsa_seed_block(stream, raw + 64);
    } else if (!femu_crypto_random_bytes(raw, sizeof(raw))) return false;
    raw[0] |= 0xC0U;
    raw[sizeof(raw) - 1U] |= 0x01U;
    rsa_limbs_from_be(p, RSA_PRIME_LIMBS, raw);
    secure_zero_mem(raw, sizeof(raw));
    if (stream && !rsa_seed_adjust(p)) continue;
    bool divisible = false;
    // tmt:ignore[comparison-boundary] d is odd so never 2048, 2049 = 3 * 683; without trial division Miller-Rabin still rejects composites
    for (uint32_t d = 3U; d < RSA_SIEVE_LIMIT && !divisible; d += 2U) {
      if (!composite[d] && rsa_mod_small(p, RSA_PRIME_LIMBS, d) == 0ULL) divisible = true;
    }
    if (!femu_crypto_prime_worth_testing(divisible, stream != NULL,
                                         divisible || stream ? 0U : rsa_mod_small(p, RSA_PRIME_LIMBS, RSA_PUBLIC_EXPONENT))) continue;
    if (rsa_is_probable_prime(p)) return true;
  }
  return false;
}

/* x^-1 mod 65537 for x in 1..65536 (Fermat: the modulus is prime). */
static uint64_t rsa_inverse_mod_e(uint64_t x) {
  uint64_t result = 1ULL;
  uint64_t base = x % RSA_PUBLIC_EXPONENT;
  uint64_t exp = RSA_PUBLIC_EXPONENT - 2ULL;
  while (exp > 0ULL) {
    if ((exp & 1ULL) != 0ULL) result = (result * base) % RSA_PUBLIC_EXPONENT;
    base = (base * base) % RSA_PUBLIC_EXPONENT;
    exp >>= 1U;
  }
  return result;
}

static bool rsa_generate(femu_rsa2048_key_t *out_key, rsa_seed_stream_t *stream, bool (*cancel)(const void *), const void *ctx) {
  if (out_key == NULL) return false;
  memset(out_key, 0, sizeof(*out_key));
  const size_t h = RSA_PRIME_LIMBS;
  uint64_t p[RSA_PRIME_LIMBS];
  uint64_t q[RSA_PRIME_LIMBS];
  uint64_t phi[FEMU_RSA2048_LIMBS];
  uint64_t numerator[FEMU_RSA2048_LIMBS + 1U];
  memset(phi, 0, sizeof(phi));
  memset(numerator, 0, sizeof(numerator));
  bool ok;
  do {
    ok = rsa_generate_prime(p, stream, cancel, ctx) && rsa_generate_prime(q, stream, cancel, ctx);
  } while (ok && stream && (rsa_limbs_equal(p, q, h) || rsa_mod_small(p, h, RSA_PUBLIC_EXPONENT) == 1 ||
                            rsa_mod_small(q, h, RSA_PUBLIC_EXPONENT) == 1));
  ok = ok && !rsa_limbs_equal(p, q, h);
  if (ok) {
    /* n = p * q */
    for (size_t i = 0U; i < h; i++) {
      uint64_t carry = 0ULL;
      for (size_t j = 0U; j < h; j++) {
        rsa_u128_t acc = (rsa_u128_t)p[i] * q[j] + out_key->n[i + j] + carry;
        out_key->n[i + j] = (uint64_t)acc;
        carry = (uint64_t)(acc >> 64U);
      }
      out_key->n[i + h] = carry;
    }
    /* phi = (p - 1) * (q - 1); both primes are odd, so clearing the low bit subtracts one. */
    p[0] &= ~1ULL;
    q[0] &= ~1ULL;
    for (size_t i = 0U; i < h; i++) {
      uint64_t carry = 0ULL;
      for (size_t j = 0U; j < h; j++) {
        rsa_u128_t acc = (rsa_u128_t)p[i] * q[j] + phi[i + j] + carry;
        phi[i + j] = (uint64_t)acc;
        carry = (uint64_t)(acc >> 64U);
      }
      phi[i + h] = carry;
    }
    /* d = (1 + c * phi) / e, with c = -phi^-1 mod e so that the division is exact. */
    uint64_t phi_mod_e = rsa_mod_small(phi, FEMU_RSA2048_LIMBS, RSA_PUBLIC_EXPONENT);
    ok = phi_mod_e != 0ULL;
    if (ok) {
      uint64_t c = RSA_PUBLIC_EXPONENT - rsa_inverse_mod_e(phi_mod_e);
      uint64_t carry = 1ULL;
      for (size_t i = 0U; i < FEMU_RSA2048_LIMBS; i++) {
        rsa_u128_t acc = (rsa_u128_t)phi[i] * c + carry;
        numerator[i] = (uint64_t)acc;
        carry = (uint64_t)(acc >> 64U);
      }
      numerator[FEMU_RSA2048_LIMBS] = carry;
      rsa_u128_t rem = 0U;
      for (size_t i = FEMU_RSA2048_LIMBS + 1U; i-- > 0U;) {
        rsa_u128_t cur = (rem << 64U) | numerator[i];
        uint64_t quotient = (uint64_t)(cur / RSA_PUBLIC_EXPONENT);
        rem = cur % RSA_PUBLIC_EXPONENT;
        if (i < FEMU_RSA2048_LIMBS) {
          out_key->d[i] = quotient;
        } else if (quotient != 0ULL) {
          ok = false;
        }
      }
      if (rem != 0U) ok = false;
    }
  }
  if (ok) {
    /* Pairwise consistency: the new key must sign something its public half verifies. */
    uint8_t probe_sig[FEMU_RSA2048_BYTES];
    ok = femu_rsa2048_sign_pkcs1_sha256(out_key, femu_slice_from_cstr("femu-rsa-pairwise-check"), probe_sig);
  }
  secure_zero_mem(p, sizeof(p));
  secure_zero_mem(q, sizeof(q));
  secure_zero_mem(phi, sizeof(phi));
  secure_zero_mem(numerator, sizeof(numerator));
  if (!ok) femu_rsa2048_wipe(out_key);
  return ok;
}

bool femu_rsa2048_generate_cancellable(femu_rsa2048_key_t *out_key, bool (*cancel)(const void *), const void *ctx) {
  return rsa_generate(out_key, NULL, cancel, ctx);
}

bool femu_rsa2048_generate_seeded(femu_rsa2048_key_t *out_key, uint64_t seed) {
  rsa_seed_stream_t stream;
  rsa_seed_init(&stream, seed);
  bool ok = rsa_generate(out_key, &stream, NULL, NULL);
  secure_zero_mem(&stream, sizeof(stream));
  return ok;
}

bool femu_rsa2048_generate(femu_rsa2048_key_t *out_key) {
  return femu_rsa2048_generate_cancellable(out_key, NULL, NULL);
}

#endif /* !C2PULSE */
