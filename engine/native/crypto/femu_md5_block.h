#ifndef FEMU_MD5_BLOCK_H
#define FEMU_MD5_BLOCK_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* MD5 (RFC 1321), a checksum only. The contracts state the RFC's own steps: FemuMd5 below is written from the RFC, with
 * its 64 constants, and the digest is proved equal to it for every message. */

_include_pulse(FemuMd5,
  module U32 = FStar.UInt32
  module U8 = FStar.UInt8
  module S = FStar.Seq
  let add (x y: U32.t) : U32.t = Pulse.Lib.C.UInt32.add_wrap x y
  let rotl (x: U32.t) (n: nat) : U32.t =
    if 0 < n && n < 32 then U32.uint_to_t (FStar.UInt.logor #32 (FStar.UInt.shift_left #32 (U32.v x) n) (FStar.UInt.shift_right #32 (U32.v x) (32 - n))) else x
  let compl (x: U32.t) : U32.t = U32.sub 4294967295ul x (* 2^32 - 1 - x is the complement of x *)
  let byte_at (m: S.seq U8.t) (i: int) : (n: nat{n < 256}) = if 0 <= i && i < S.length m then U8.v (S.index m i) else 0
  (* Section 2: word t of a block, the low byte first. *)
  let le (m: S.seq U8.t) (t: int) : U32.t =
    U32.uint_to_t (byte_at m (4 * t) + 256 * byte_at m (4 * t + 1) + 65536 * byte_at m (4 * t + 2) + 16777216 * byte_at m (4 * t + 3))
  let le_byte (w: U32.t) (j: int) : int =
    if j = 0 then U32.v w % 256 else if j = 1 then (U32.v w / 256) % 256 else if j = 2 then (U32.v w / 65536) % 256 else U32.v w / 16777216
  (* Section 3.4: the four auxiliary functions. *)
  let f (x y z: U32.t) : U32.t = U32.logor (U32.logand x y) (U32.logand (compl x) z)
  let g (x y z: U32.t) : U32.t = U32.logor (U32.logand x z) (U32.logand y (compl z))
  let h (x y z: U32.t) : U32.t = U32.logxor (U32.logxor x y) z
  let i (x y z: U32.t) : U32.t = U32.logxor y (U32.logor x (compl z))
  (* a = b + ((a + F(b,c,d) + X + T) rotated left by s), from the value of the auxiliary function. *)
  let op (a b aux x: U32.t) (s: nat) (t: U32.t) : U32.t = add b (rotl (add (add (add a aux) x) t) s)
  (* The word, the shift and the constant of step n, from 0: the table [ABCD k s i] of the RFC, and T[n + 1]. *)
  [@@"opaque_to_smt"]
  let idx (n: nat) : int =
    if n < 16 then n else if n < 32 then (5 * n + 1) % 16 else if n < 48 then (3 * n + 5) % 16 else (7 * n) % 16
  [@@"opaque_to_smt"]
  let shift (n: nat) : nat =
    let j = n % 4 in
    if n < 16 then (if j = 0 then 7 else if j = 1 then 12 else if j = 2 then 17 else 22)
    else if n < 32 then (if j = 0 then 5 else if j = 1 then 9 else if j = 2 then 14 else 20)
    else if n < 48 then (if j = 0 then 4 else if j = 1 then 11 else if j = 2 then 16 else 23)
    else (if j = 0 then 6 else if j = 1 then 10 else if j = 2 then 15 else 21)
  [@@"opaque_to_smt"]
  let sine (n: nat) : U32.t =
    if n = 0 then 3614090360ul else if n = 1 then 3905402710ul else if n = 2 then 606105819ul else if n = 3 then 3250441966ul
    else if n = 4 then 4118548399ul else if n = 5 then 1200080426ul else if n = 6 then 2821735955ul else if n = 7 then 4249261313ul
    else if n = 8 then 1770035416ul else if n = 9 then 2336552879ul else if n = 10 then 4294925233ul else if n = 11 then 2304563134ul
    else if n = 12 then 1804603682ul else if n = 13 then 4254626195ul else if n = 14 then 2792965006ul else if n = 15 then 1236535329ul
    else if n = 16 then 4129170786ul else if n = 17 then 3225465664ul else if n = 18 then 643717713ul else if n = 19 then 3921069994ul
    else if n = 20 then 3593408605ul else if n = 21 then 38016083ul else if n = 22 then 3634488961ul else if n = 23 then 3889429448ul
    else if n = 24 then 568446438ul else if n = 25 then 3275163606ul else if n = 26 then 4107603335ul else if n = 27 then 1163531501ul
    else if n = 28 then 2850285829ul else if n = 29 then 4243563512ul else if n = 30 then 1735328473ul else if n = 31 then 2368359562ul
    else if n = 32 then 4294588738ul else if n = 33 then 2272392833ul else if n = 34 then 1839030562ul else if n = 35 then 4259657740ul
    else if n = 36 then 2763975236ul else if n = 37 then 1272893353ul else if n = 38 then 4139469664ul else if n = 39 then 3200236656ul
    else if n = 40 then 681279174ul else if n = 41 then 3936430074ul else if n = 42 then 3572445317ul else if n = 43 then 76029189ul
    else if n = 44 then 3654602809ul else if n = 45 then 3873151461ul else if n = 46 then 530742520ul else if n = 47 then 3299628645ul
    else if n = 48 then 4096336452ul else if n = 49 then 1126891415ul else if n = 50 then 2878612391ul else if n = 51 then 4237533241ul
    else if n = 52 then 1700485571ul else if n = 53 then 2399980690ul else if n = 54 then 4293915773ul else if n = 55 then 2240044497ul
    else if n = 56 then 1873313359ul else if n = 57 then 4264355552ul else if n = 58 then 2734768916ul else if n = 59 then 1309151649ul
    else if n = 60 then 4149444226ul else if n = 61 then 3174756917ul else if n = 62 then 718787259ul else if n = 63 then 3951481745ul
    else 0ul
  type st = { a: U32.t; b: U32.t; c: U32.t; d: U32.t }
  let aux (n: nat) (s: st) : U32.t =
    if n < 16 then f s.b s.c s.d else if n < 32 then g s.b s.c s.d else if n < 48 then h s.b s.c s.d else i s.b s.c s.d
  let step1 (n: nat) (blk: S.seq U8.t) (s: st) : st =
    { a = s.d; b = op s.a s.b (aux n s) (le blk (idx n)) (shift n) (sine n); c = s.b; d = s.c }
  let rec steps (q: st) (blk: S.seq U8.t) (n: nat) : Tot st (decreases n) =
    if n = 0 then q else step1 (n - 1) blk (steps q blk (n - 1))
  let compress (q: st) (blk: S.seq U8.t) : st =
    let s = steps q blk 64 in { a = add q.a s.a; b = add q.b s.b; c = add q.c s.c; d = add q.d s.d }
  let word (q: S.seq U32.t) (i: nat) : U32.t = if i < S.length q then S.index q i else 0ul
  let of_words (q: S.seq U32.t) : st = { a = word q 0; b = word q 1; c = word q 2; d = word q 3 }
  (* Opaque, so that no proof unrolls the 64 steps; the lemmas below open them. *)
  [@@"opaque_to_smt"]
  let at_step (q: S.seq U32.t) (blk: S.seq U8.t) (n: nat) (a b c d: U32.t) : prop =
    steps (of_words q) blk n == { a = a; b = b; c = c; d = d }
  let start (q: S.seq U32.t) (blk: S.seq U8.t) : Lemma (at_step q blk 0 (word q 0) (word q 1) (word q 2) (word q 3)) =
    reveal_opaque (`%at_step) at_step
  (* A row of the RFC table as the C code spells it. F* computes the comparison for each literal row, so the solver
     never sees the 64 constants. *)
  let row (n k s: nat) (t: U32.t) : prop = idx n == k /\ shift n == s /\ sine n == t
  let row_is (n k s: nat) (t: U32.t)
    : Lemma (requires norm [delta_only [`%row; `%idx; `%shift; `%sine]; iota; zeta; primops] (row n k s t))
            (ensures idx n == k /\ shift n == s /\ sine n == t) =
    norm_spec [delta_only [`%row; `%idx; `%shift; `%sine]; iota; zeta; primops] (row n k s t)
  let next_f (q: S.seq U32.t) (blk: S.seq U8.t) (n k s: nat) (t a b c d: U32.t)
    : Lemma (requires at_step q blk n a b c d /\ 0 <= n /\ n < 16
                      /\ norm [delta_only [`%row; `%idx; `%shift; `%sine]; iota; zeta; primops] (row n k s t))
            (ensures at_step q blk (n + 1) d (op a b (f b c d) (le blk k) s t) b c) =
    reveal_opaque (`%at_step) at_step;
    row_is n k s t
  let next_g (q: S.seq U32.t) (blk: S.seq U8.t) (n k s: nat) (t a b c d: U32.t)
    : Lemma (requires at_step q blk n a b c d /\ 16 <= n /\ n < 32
                      /\ norm [delta_only [`%row; `%idx; `%shift; `%sine]; iota; zeta; primops] (row n k s t))
            (ensures at_step q blk (n + 1) d (op a b (g b c d) (le blk k) s t) b c) =
    reveal_opaque (`%at_step) at_step;
    row_is n k s t
  let next_h (q: S.seq U32.t) (blk: S.seq U8.t) (n k s: nat) (t a b c d: U32.t)
    : Lemma (requires at_step q blk n a b c d /\ 32 <= n /\ n < 48
                      /\ norm [delta_only [`%row; `%idx; `%shift; `%sine]; iota; zeta; primops] (row n k s t))
            (ensures at_step q blk (n + 1) d (op a b (h b c d) (le blk k) s t) b c) =
    reveal_opaque (`%at_step) at_step;
    row_is n k s t
  let next_i (q: S.seq U32.t) (blk: S.seq U8.t) (n k s: nat) (t a b c d: U32.t)
    : Lemma (requires at_step q blk n a b c d /\ 48 <= n /\ n < 64
                      /\ norm [delta_only [`%row; `%idx; `%shift; `%sine]; iota; zeta; primops] (row n k s t))
            (ensures at_step q blk (n + 1) d (op a b (i b c d) (le blk k) s t) b c) =
    reveal_opaque (`%at_step) at_step;
    row_is n k s t
  (* Section 3.4 applied to whole blocks of a message, from the state q. *)
  let tail (m: S.seq U8.t) (i: int) : S.seq U8.t = if 0 <= i && i <= S.length m then S.slice m i (S.length m) else m
  let rec blocks (q: st) (m: S.seq U8.t) (n: nat) : Tot st (decreases n) =
    if n = 0 then q else compress (blocks q m (n - 1)) (tail m (64 * (n - 1)))
  [@@"opaque_to_smt"]
  let compressed (p0 p1 p2 p3: U32.t) (blk: S.seq U8.t) (a b c d: U32.t) : prop =
    compress { a = p0; b = p1; c = p2; d = p3 } blk == { a = a; b = b; c = c; d = d }
  let finish_steps (q: S.seq U32.t) (blk: S.seq U8.t) (a b c d: U32.t)
    : Lemma (requires at_step q blk 64 a b c d)
            (ensures compressed (word q 0) (word q 1) (word q 2) (word q 3) blk
                       (add (word q 0) a) (add (word q 1) b) (add (word q 2) c) (add (word q 3) d)) =
    reveal_opaque (`%at_step) at_step;
    reveal_opaque (`%compressed) compressed
  [@@"opaque_to_smt"]
  let at_blocks (p0 p1 p2 p3: U32.t) (m: S.seq U8.t) (n: nat) (a b c d: U32.t) : prop =
    blocks { a = p0; b = p1; c = p2; d = p3 } m n == { a = a; b = b; c = c; d = d }
  let blocks_start (a b c d: U32.t) (m: S.seq U8.t) : Lemma (at_blocks a b c d m 0 a b c d) =
    reveal_opaque (`%at_blocks) at_blocks
  let blocks_next (p0 p1 p2 p3: U32.t) (m: S.seq U8.t) (n: nat) (o0 o1 o2 o3 a b c d: U32.t)
    : Lemma (requires at_blocks p0 p1 p2 p3 m n o0 o1 o2 o3 /\ compressed o0 o1 o2 o3 (tail m (64 * n)) a b c d)
            (ensures at_blocks p0 p1 p2 p3 m (n + 1) a b c d) =
    reveal_opaque (`%at_blocks) at_blocks;
    reveal_opaque (`%compressed) compressed
  (* Sections 3.1 and 3.2: the last `len` bytes of a message of `size` bytes, a byte 128, zeros, and the low 64 bits of
     the length in bits, the low byte first, at the end of the first block with room for them. *)
  let bits_byte (size: nat) (j: int) : int =
    let v = (8 * size) % 18446744073709551616 in
    if j = 0 then v % 256 else if j = 1 then (v / 256) % 256 else if j = 2 then (v / 65536) % 256
    else if j = 3 then (v / 16777216) % 256 else if j = 4 then (v / 4294967296) % 256
    else if j = 5 then (v / 1099511627776) % 256 else if j = 6 then (v / 281474976710656) % 256
    else (v / 72057594037927936) % 256
  let room (len: int) : int = if len < 56 then 64 else 128
  let pad_byte (m: S.seq U8.t) (from len size k: nat) : int =
    if k < len then byte_at m (from + k) else if k = len then 128
    else if k < room len && k >= room len - 8 then bits_byte size (k - (room len - 8)) else 0
  let clip (v: int) : U8.t = if 0 <= v && v < 256 then U8.uint_to_t v else 0uy
  let padded (m: S.seq U8.t) (from len size: nat) : S.seq U8.t =
    S.init 128 (fun (k: nat{k < 128}) -> clip (pad_byte m from len size k))
  let eq_here (x y: int) : Lemma (requires x == y) (ensures x == y) = ()
  let padded_is (p m: S.seq U8.t) (from len size: nat)
    : Lemma (requires S.length p == 128
                      /\ (forall (k: FStar.SizeT.t). FStar.SizeT.v k < 128 ==>
                         FStar.SizeT.v k < S.length p /\ U8.v (S.index p (FStar.SizeT.v k)) == pad_byte m from len size (FStar.SizeT.v k)))
            (ensures p == padded m from len size) =
    let q = padded m from len size in
    let same (k: nat{k < 128}) : Lemma (S.index p k == S.index q k) =
      FStar.SizeT.fits_at_least_16 k;
      let z = FStar.SizeT.uint_to_t k in
      eq_here (FStar.SizeT.v z) k
    in
    FStar.Classical.forall_intro same;
    S.lemma_eq_intro p q;
    S.lemma_eq_elim p q
  (* The state after the padded end of a message. *)
  [@@"opaque_to_smt"]
  let ended (p0 p1 p2 p3: U32.t) (m: S.seq U8.t) (from len size: nat) (a b c d: U32.t) : prop =
    at_blocks p0 p1 p2 p3 (padded m from len size) (room len / 64) a b c d
  let ended_is (p0 p1 p2 p3: U32.t) (p m: S.seq U8.t) (from len size: nat) (a b c d: U32.t)
    : Lemma (requires p == padded m from len size /\ at_blocks p0 p1 p2 p3 p (room len / 64) a b c d)
            (ensures ended p0 p1 p2 p3 m from len size a b c d) =
    reveal_opaque (`%ended) ended
  (* Section 3.5: byte k of the digest. *)
  let reg (s: st) (k: int) : U32.t = if k = 0 then s.a else if k = 1 then s.b else if k = 2 then s.c else s.d
  let out_byte (a b c d: U32.t) (k: nat) : int = le_byte (reg { a = a; b = b; c = c; d = d } (k / 4)) (k % 4)
  (* The digest of the rest of a message: `size` bytes in all, the last `len` of them in m, after the state p0 to p3. *)
  let finish (p0 p1 p2 p3: U32.t) (m: S.seq U8.t) (from len size: nat) : st =
    blocks { a = p0; b = p1; c = p2; d = p3 } (padded m from len size) (room len / 64)
  [@@"opaque_to_smt"]
  let finish_byte (p0 p1 p2 p3: U32.t) (m: S.seq U8.t) (from len size k: nat) : int =
    let s = finish p0 p1 p2 p3 m from len size in out_byte s.a s.b s.c s.d k
  let finish_bytes (p0 p1 p2 p3: U32.t) (m: S.seq U8.t) (from len size: nat) (a b c d: U32.t)
    : Lemma (requires ended p0 p1 p2 p3 m from len size a b c d)
            (ensures forall (k: nat). finish_byte p0 p1 p2 p3 m from len size k == out_byte a b c d k) =
    reveal_opaque (`%ended) ended;
    reveal_opaque (`%at_blocks) at_blocks;
    reveal_opaque (`%finish_byte) finish_byte
  (* The whole digest, from the initial state of section 3.3. *)
  [@@"opaque_to_smt"]
  let md5_byte (m: S.seq U8.t) (k: nat) : int =
    let len = S.length m in
    let n = len / 64 in
    let q = blocks { a = 0x67452301ul; b = 0xefcdab89ul; c = 0x98badcfeul; d = 0x10325476ul } m n in
    finish_byte q.a q.b q.c q.d m (64 * n) (len - 64 * n) len k
  let md5_bytes (m: S.seq U8.t) (n: nat) (a b c d: U32.t)
    : Lemma (requires n == S.length m / 64 /\ at_blocks 0x67452301ul 0xefcdab89ul 0x98badcfeul 0x10325476ul m n a b c d)
            (ensures forall (k: nat). md5_byte m k == finish_byte a b c d m (64 * n) (S.length m - 64 * n) (S.length m) k) =
    reveal_opaque (`%at_blocks) at_blocks;
    reveal_opaque (`%md5_byte) md5_byte
  let at_index (i: FStar.SizeT.t) (n: nat) : prop = FStar.SizeT.v i == n
  let indices4 (_: unit) : Lemma (at_index 0sz 0 /\ at_index 1sz 1 /\ at_index 2sz 2 /\ at_index 3sz 3) = ()
  let indices16 (_: unit)
    : Lemma (at_index 0sz 0 /\ at_index 1sz 1 /\ at_index 2sz 2 /\ at_index 3sz 3 /\ at_index 4sz 4 /\ at_index 5sz 5
             /\ at_index 6sz 6 /\ at_index 7sz 7 /\ at_index 8sz 8 /\ at_index 9sz 9 /\ at_index 10sz 10
             /\ at_index 11sz 11 /\ at_index 12sz 12 /\ at_index 13sz 13 /\ at_index 14sz 14 /\ at_index 15sz 15) = ()
); /* (the `;` ends the block for scripts/check-proved-c.py) */

static inline uint32_t femu_md5_rotl(uint32_t x, uint32_t s)
  _requires(s > 0 && s < 32)
  _ensures((_Bool)_inline_pulse($(return) == FemuMd5.rotl $(x) (UInt32.v $(s))))
{
  return (x << s) | (x >> (32U - s));
}

/* Word i of a block, the low byte first. */
static inline uint32_t femu_md5_word(_array const uint8_t *block, size_t i)
  _requires(i < 16 && block._length >= 64)
  _ensures((_Bool)_inline_pulse($(return) == FemuMd5.le (reveal val_block) (SizeT.v $(i))))
{
  size_t at = i * 4U;
  return (uint32_t)block[at] + (uint32_t)block[at + 1U] * 256U + (uint32_t)block[at + 2U] * 65536U +
         (uint32_t)block[at + 3U] * 16777216U;
}

/* One step of each round: the new value of the RFC's register a. */
static inline uint32_t femu_md5_step_f(uint32_t a, uint32_t b, uint32_t c, uint32_t d, uint32_t x, uint32_t s, uint32_t t)
  _requires(s > 0 && s < 32)
  _ensures((_Bool)_inline_pulse($(return) == FemuMd5.op $(a) $(b) (FemuMd5.f $(b) $(c) $(d)) $(x) (UInt32.v $(s)) $(t)))
{
  uint32_t aux = (b & c) | ((~b) & d);
  uint32_t turned = femu_md5_rotl(a + aux + x + t, s);
  return b + turned;
}

static inline uint32_t femu_md5_step_g(uint32_t a, uint32_t b, uint32_t c, uint32_t d, uint32_t x, uint32_t s, uint32_t t)
  _requires(s > 0 && s < 32)
  _ensures((_Bool)_inline_pulse($(return) == FemuMd5.op $(a) $(b) (FemuMd5.g $(b) $(c) $(d)) $(x) (UInt32.v $(s)) $(t)))
{
  uint32_t aux = (b & d) | (c & (~d));
  uint32_t turned = femu_md5_rotl(a + aux + x + t, s);
  return b + turned;
}

static inline uint32_t femu_md5_step_h(uint32_t a, uint32_t b, uint32_t c, uint32_t d, uint32_t x, uint32_t s, uint32_t t)
  _requires(s > 0 && s < 32)
  _ensures((_Bool)_inline_pulse($(return) == FemuMd5.op $(a) $(b) (FemuMd5.h $(b) $(c) $(d)) $(x) (UInt32.v $(s)) $(t)))
{
  uint32_t aux = (b ^ c) ^ d;
  uint32_t turned = femu_md5_rotl(a + aux + x + t, s);
  return b + turned;
}

static inline uint32_t femu_md5_step_i(uint32_t a, uint32_t b, uint32_t c, uint32_t d, uint32_t x, uint32_t s, uint32_t t)
  _requires(s > 0 && s < 32)
  _ensures((_Bool)_inline_pulse($(return) == FemuMd5.op $(a) $(b) (FemuMd5.i $(b) $(c) $(d)) $(x) (UInt32.v $(s)) $(t)))
{
  uint32_t aux = c ^ (b | (~d));
  uint32_t turned = femu_md5_rotl(a + aux + x + t, s);
  return b + turned;
}

/* `a = b + ((a + F(b, c, d) + X[k] + T[n + 1]) <<< s)`, step n of the 64, and what it means for the spec. */
#define FEMU_MD5_OP(aux, a, b, c, d, n, k, s, t)                                                                  \
  _ghost_stmt(FemuMd5.next_##aux (reveal val_state) (reveal val_block) n k (UInt32.v $(s)) $(t) $(a) $(b) $(c) $(d)); \
  a = femu_md5_step_##aux(a, b, c, d, femu_md5_word(block, k##U), s, t)

#define FEMU_MD5_AT(n) \
  (_Bool)_inline_pulse(FemuMd5.at_step (reveal val_state) (reveal val_block) n $(v[0]) $(v[1]) $(v[2]) $(v[3]))

static inline void femu_md5_round1(_array const uint32_t *state, _array const uint8_t *block, _array uint32_t *v)
  _requires(state._length == 4 && block._length >= 64 && v._length == 4)
  _requires(FEMU_MD5_AT(0))
  _ensures(v._length == 4)
  _ensures(FEMU_MD5_AT(16))
{
  (void)state;
  uint32_t a = v[0U], b = v[1U], c = v[2U], d = v[3U];
  _ghost_stmt(FemuMd5.indices16 ());
  FEMU_MD5_OP(f, a, b, c, d, 0, 0, 7U, 0xd76aa478U);
  FEMU_MD5_OP(f, d, a, b, c, 1, 1, 12U, 0xe8c7b756U);
  FEMU_MD5_OP(f, c, d, a, b, 2, 2, 17U, 0x242070dbU);
  FEMU_MD5_OP(f, b, c, d, a, 3, 3, 22U, 0xc1bdceeeU);
  FEMU_MD5_OP(f, a, b, c, d, 4, 4, 7U, 0xf57c0fafU);
  FEMU_MD5_OP(f, d, a, b, c, 5, 5, 12U, 0x4787c62aU);
  FEMU_MD5_OP(f, c, d, a, b, 6, 6, 17U, 0xa8304613U);
  FEMU_MD5_OP(f, b, c, d, a, 7, 7, 22U, 0xfd469501U);
  FEMU_MD5_OP(f, a, b, c, d, 8, 8, 7U, 0x698098d8U);
  FEMU_MD5_OP(f, d, a, b, c, 9, 9, 12U, 0x8b44f7afU);
  FEMU_MD5_OP(f, c, d, a, b, 10, 10, 17U, 0xffff5bb1U);
  FEMU_MD5_OP(f, b, c, d, a, 11, 11, 22U, 0x895cd7beU);
  FEMU_MD5_OP(f, a, b, c, d, 12, 12, 7U, 0x6b901122U);
  FEMU_MD5_OP(f, d, a, b, c, 13, 13, 12U, 0xfd987193U);
  FEMU_MD5_OP(f, c, d, a, b, 14, 14, 17U, 0xa679438eU);
  FEMU_MD5_OP(f, b, c, d, a, 15, 15, 22U, 0x49b40821U);
  v[0U] = a;
  v[1U] = b;
  v[2U] = c;
  v[3U] = d;
}

static inline void femu_md5_round2(_array const uint32_t *state, _array const uint8_t *block, _array uint32_t *v)
  _requires(state._length == 4 && block._length >= 64 && v._length == 4)
  _requires(FEMU_MD5_AT(16))
  _ensures(v._length == 4)
  _ensures(FEMU_MD5_AT(32))
{
  (void)state;
  uint32_t a = v[0U], b = v[1U], c = v[2U], d = v[3U];
  _ghost_stmt(FemuMd5.indices16 ());
  FEMU_MD5_OP(g, a, b, c, d, 16, 1, 5U, 0xf61e2562U);
  FEMU_MD5_OP(g, d, a, b, c, 17, 6, 9U, 0xc040b340U);
  FEMU_MD5_OP(g, c, d, a, b, 18, 11, 14U, 0x265e5a51U);
  FEMU_MD5_OP(g, b, c, d, a, 19, 0, 20U, 0xe9b6c7aaU);
  FEMU_MD5_OP(g, a, b, c, d, 20, 5, 5U, 0xd62f105dU);
  FEMU_MD5_OP(g, d, a, b, c, 21, 10, 9U, 0x02441453U);
  FEMU_MD5_OP(g, c, d, a, b, 22, 15, 14U, 0xd8a1e681U);
  FEMU_MD5_OP(g, b, c, d, a, 23, 4, 20U, 0xe7d3fbc8U);
  FEMU_MD5_OP(g, a, b, c, d, 24, 9, 5U, 0x21e1cde6U);
  FEMU_MD5_OP(g, d, a, b, c, 25, 14, 9U, 0xc33707d6U);
  FEMU_MD5_OP(g, c, d, a, b, 26, 3, 14U, 0xf4d50d87U);
  FEMU_MD5_OP(g, b, c, d, a, 27, 8, 20U, 0x455a14edU);
  FEMU_MD5_OP(g, a, b, c, d, 28, 13, 5U, 0xa9e3e905U);
  FEMU_MD5_OP(g, d, a, b, c, 29, 2, 9U, 0xfcefa3f8U);
  FEMU_MD5_OP(g, c, d, a, b, 30, 7, 14U, 0x676f02d9U);
  FEMU_MD5_OP(g, b, c, d, a, 31, 12, 20U, 0x8d2a4c8aU);
  v[0U] = a;
  v[1U] = b;
  v[2U] = c;
  v[3U] = d;
}

static inline void femu_md5_round3(_array const uint32_t *state, _array const uint8_t *block, _array uint32_t *v)
  _requires(state._length == 4 && block._length >= 64 && v._length == 4)
  _requires(FEMU_MD5_AT(32))
  _ensures(v._length == 4)
  _ensures(FEMU_MD5_AT(48))
{
  (void)state;
  uint32_t a = v[0U], b = v[1U], c = v[2U], d = v[3U];
  _ghost_stmt(FemuMd5.indices16 ());
  FEMU_MD5_OP(h, a, b, c, d, 32, 5, 4U, 0xfffa3942U);
  FEMU_MD5_OP(h, d, a, b, c, 33, 8, 11U, 0x8771f681U);
  FEMU_MD5_OP(h, c, d, a, b, 34, 11, 16U, 0x6d9d6122U);
  FEMU_MD5_OP(h, b, c, d, a, 35, 14, 23U, 0xfde5380cU);
  FEMU_MD5_OP(h, a, b, c, d, 36, 1, 4U, 0xa4beea44U);
  FEMU_MD5_OP(h, d, a, b, c, 37, 4, 11U, 0x4bdecfa9U);
  FEMU_MD5_OP(h, c, d, a, b, 38, 7, 16U, 0xf6bb4b60U);
  FEMU_MD5_OP(h, b, c, d, a, 39, 10, 23U, 0xbebfbc70U);
  FEMU_MD5_OP(h, a, b, c, d, 40, 13, 4U, 0x289b7ec6U);
  FEMU_MD5_OP(h, d, a, b, c, 41, 0, 11U, 0xeaa127faU);
  FEMU_MD5_OP(h, c, d, a, b, 42, 3, 16U, 0xd4ef3085U);
  FEMU_MD5_OP(h, b, c, d, a, 43, 6, 23U, 0x04881d05U);
  FEMU_MD5_OP(h, a, b, c, d, 44, 9, 4U, 0xd9d4d039U);
  FEMU_MD5_OP(h, d, a, b, c, 45, 12, 11U, 0xe6db99e5U);
  FEMU_MD5_OP(h, c, d, a, b, 46, 15, 16U, 0x1fa27cf8U);
  FEMU_MD5_OP(h, b, c, d, a, 47, 2, 23U, 0xc4ac5665U);
  v[0U] = a;
  v[1U] = b;
  v[2U] = c;
  v[3U] = d;
}

static inline void femu_md5_round4(_array const uint32_t *state, _array const uint8_t *block, _array uint32_t *v)
  _requires(state._length == 4 && block._length >= 64 && v._length == 4)
  _requires(FEMU_MD5_AT(48))
  _ensures(v._length == 4)
  _ensures(FEMU_MD5_AT(64))
{
  (void)state;
  uint32_t a = v[0U], b = v[1U], c = v[2U], d = v[3U];
  _ghost_stmt(FemuMd5.indices16 ());
  FEMU_MD5_OP(i, a, b, c, d, 48, 0, 6U, 0xf4292244U);
  FEMU_MD5_OP(i, d, a, b, c, 49, 7, 10U, 0x432aff97U);
  FEMU_MD5_OP(i, c, d, a, b, 50, 14, 15U, 0xab9423a7U);
  FEMU_MD5_OP(i, b, c, d, a, 51, 5, 21U, 0xfc93a039U);
  FEMU_MD5_OP(i, a, b, c, d, 52, 12, 6U, 0x655b59c3U);
  FEMU_MD5_OP(i, d, a, b, c, 53, 3, 10U, 0x8f0ccc92U);
  FEMU_MD5_OP(i, c, d, a, b, 54, 10, 15U, 0xffeff47dU);
  FEMU_MD5_OP(i, b, c, d, a, 55, 1, 21U, 0x85845dd1U);
  FEMU_MD5_OP(i, a, b, c, d, 56, 8, 6U, 0x6fa87e4fU);
  FEMU_MD5_OP(i, d, a, b, c, 57, 15, 10U, 0xfe2ce6e0U);
  FEMU_MD5_OP(i, c, d, a, b, 58, 6, 15U, 0xa3014314U);
  FEMU_MD5_OP(i, b, c, d, a, 59, 13, 21U, 0x4e0811a1U);
  FEMU_MD5_OP(i, a, b, c, d, 60, 4, 6U, 0xf7537e82U);
  FEMU_MD5_OP(i, d, a, b, c, 61, 11, 10U, 0xbd3af235U);
  FEMU_MD5_OP(i, c, d, a, b, 62, 2, 15U, 0x2ad7d2bbU);
  FEMU_MD5_OP(i, b, c, d, a, 63, 9, 21U, 0xeb86d391U);
  v[0U] = a;
  v[1U] = b;
  v[2U] = c;
  v[3U] = d;
}

#define FEMU_MD5_SUM(i) (_Bool)_inline_pulse($(state[i]) == FemuMd5.add $(_old(state[i])) $(v[i]))

/* The end of a block: the registers are added to the state it started from. */
static inline void femu_md5_add(_array uint32_t *state, _array const uint32_t *v)
  _requires(state._length == 4 && v._length == 4)
  _ensures(state._length == 4)
  _ensures(FEMU_MD5_SUM(0) && FEMU_MD5_SUM(1) && FEMU_MD5_SUM(2) && FEMU_MD5_SUM(3))
{
  size_t i = 0U;
  while (i < 4U)
    _invariant(i <= 4U && state._length == 4)
    _invariant(_forall(size_t k, k < i ==> (_Bool)_inline_pulse($(state[k]) == FemuMd5.add $(_old(state[k])) $(v[k]))))
    _invariant(_forall(size_t k, (k >= i && k < 4) ==> state[k] == _old(state[k])))
    _decreases(4U - i)
  {
    state[i] = state[i] + v[i];
    i = i + 1U;
  }
  _ghost_stmt(FemuMd5.indices4 ());
}

/* The state after the 64 bytes at `block`. */
static inline void femu_md5_block(_array uint32_t *state, _array const uint8_t *block)
  _requires(state._length == 4 && block._length >= 64)
  _ensures(state._length == 4)
  _ensures((_Bool)_inline_pulse(FemuMd5.compressed $(_old(state[0])) $(_old(state[1])) $(_old(state[2])) $(_old(state[3]))
                                                     (reveal val_block)
                                                     $(state[0]) $(state[1]) $(state[2]) $(state[3])))
{
  uint32_t v[4] = {0U};
  v[0U] = state[0U];
  v[1U] = state[1U];
  v[2U] = state[2U];
  v[3U] = state[3U];
  _ghost_stmt(FemuMd5.start (reveal val_state) (reveal val_block));
  femu_md5_round1(state, block, v);
  femu_md5_round2(state, block, v);
  femu_md5_round3(state, block, v);
  femu_md5_round4(state, block, v);
  _ghost_stmt(FemuMd5.finish_steps (reveal val_state) (reveal val_block) $(v[0U]) $(v[1U]) $(v[2U]) $(v[3U]));
  femu_md5_add(state, v);
}

#define FEMU_MD5_BLOCKS(s, m, n)                                                                                         \
  (_Bool)_inline_pulse(FemuMd5.at_blocks $(_old(s[0])) $(_old(s[1])) $(_old(s[2])) $(_old(s[3])) (reveal val_##m) \
                                         (SizeT.v $(n)) $(s[0]) $(s[1]) $(s[2]) $(s[3]))

/* The state after the first `n` blocks of `m`. */
static inline void femu_md5_blocks(_array uint32_t *state, _array const uint8_t *m, size_t n)
  _requires(state._length == 4 && 64 * (_specint)n <= (_specint)m._length)
  _ensures(state._length == 4)
  _ensures(FEMU_MD5_BLOCKS(state, m, n))
{
  _ghost_stmt(FemuMd5.blocks_start $(state[0U]) $(state[1U]) $(state[2U]) $(state[3U]) (reveal val_m));
  size_t i = 0U;
  while (i < n)
    _invariant(i <= n && state._length == 4)
    _invariant(FEMU_MD5_BLOCKS(state, m, i))
    _decreases(n - i)
  {
    uint32_t a = state[0U], b = state[1U], c = state[2U], d = state[3U];
    (void)a;
    (void)b;
    (void)c;
    (void)d;
    femu_md5_block(state, m + i * 64U);
    _ghost_stmt(FemuMd5.blocks_next (FemuMd5.word (reveal val_state) 0) (FemuMd5.word (reveal val_state) 1)
                                    (FemuMd5.word (reveal val_state) 2) (FemuMd5.word (reveal val_state) 3) (reveal val_m)
                                    (SizeT.v $(i)) $(a) $(b) $(c) $(d) $(state[0U]) $(state[1U]) $(state[2U]) $(state[3U]));
    i = i + 1U;
  }
}

/* Byte j of the 64-bit length in bits of a message of `total` bytes, the low byte first. */
static inline uint8_t femu_md5_bits_byte(uint64_t total, size_t j)
  _requires(j < 8)
  _ensures((_specint)return == (_specint)_inline_pulse(FemuMd5.bits_byte (UInt64.v $(total)) (SizeT.v $(j))))
{
  uint64_t bits = total * 8U;
  if (j == 0U) return (uint8_t)(bits % 256U);
  if (j == 1U) return (uint8_t)((bits / 256U) % 256U);
  if (j == 2U) return (uint8_t)((bits / 65536U) % 256U);
  if (j == 3U) return (uint8_t)((bits / 16777216U) % 256U);
  if (j == 4U) return (uint8_t)((bits / 4294967296U) % 256U);
  if (j == 5U) return (uint8_t)((bits / 1099511627776U) % 256U);
  if (j == 6U) return (uint8_t)((bits / 281474976710656U) % 256U);
  return (uint8_t)((bits / 72057594037927936U) % 256U);
}

#define FEMU_MD5_PAD(k)                                                                                                  \
  ((_specint)pad[k] == (_specint)_inline_pulse(FemuMd5.pad_byte (reveal val_m) (SizeT.v $(from)) (SizeT.v $(len)) \
                                                                (UInt64.v $(total)) (SizeT.v $(k))))

/* Byte i of the last blocks (see `femu_md5_pad`). */
static inline uint8_t femu_md5_pad_byte(_array const uint8_t *m, size_t from, size_t len, uint64_t total, size_t i)
  _requires(len < 64 && i < 128 && (_specint)from + (_specint)len <= (_specint)m._length)
  _ensures((_specint)return == (_specint)_inline_pulse(FemuMd5.pad_byte (reveal val_m) (SizeT.v $(from)) (SizeT.v $(len))
                                                                        (UInt64.v $(total)) (SizeT.v $(i))))
{
  if (i < len) return m[from + i];
  if (i == len) return 128U;
  size_t bits = 120U;
  if (len < 56U) bits = 56U;
  if (i < bits || i - bits >= 8U) return 0U;
  return femu_md5_bits_byte(total, i - bits);
}

/* The last blocks of a message of `total` bytes whose last `len` bytes are at `m + from`: one block, or two when the
 * mark and the length do not fit in the first. */
static inline void femu_md5_pad(_array uint8_t *pad, _array const uint8_t *m, size_t from, size_t len, uint64_t total)
  _requires(pad._length == 128 && len < 64 && (_specint)from + (_specint)len <= (_specint)m._length)
  _ensures(pad._length == 128)
  _ensures(_forall(size_t k, k < 128 ==> FEMU_MD5_PAD(k)))
{
  size_t i = 0U;
  while (i < 128U)
    _invariant(i <= 128U && pad._length == 128)
    _invariant(_forall(size_t k, k < i ==> FEMU_MD5_PAD(k)))
    _decreases(128U - i)
  {
    pad[i] = femu_md5_pad_byte(m, from, len, total, i);
    i = i + 1U;
  }
}

/* The state after the padded end of the message (see `femu_md5_pad`). */
static inline void femu_md5_last(_array uint32_t *state, _array const uint8_t *pad, _array const uint8_t *m, size_t from,
                                 size_t len, uint64_t total)
  _requires(state._length == 4 && pad._length == 128 && len < 64)
  _requires(_forall(size_t k, k < 128 ==> FEMU_MD5_PAD(k)))
  _ensures(state._length == 4)
  _ensures((_Bool)_inline_pulse(FemuMd5.ended $(_old(state[0])) $(_old(state[1])) $(_old(state[2])) $(_old(state[3])) (reveal val_m)
                                              (SizeT.v $(from)) (SizeT.v $(len)) (UInt64.v $(total))
                                              $(state[0]) $(state[1]) $(state[2]) $(state[3])))
{
  (void)m;
  (void)from;
  (void)total;
  size_t n = 2U;
  if (len < 56U) n = 1U;
  _ghost_stmt(FemuMd5.padded_is (reveal val_pad) (reveal val_m) (SizeT.v $(from)) (SizeT.v $(len)) (UInt64.v $(total)));
  femu_md5_blocks(state, pad, n);
  _ghost_stmt(FemuMd5.ended_is (FemuMd5.word (reveal val_state) 0) (FemuMd5.word (reveal val_state) 1)
                               (FemuMd5.word (reveal val_state) 2) (FemuMd5.word (reveal val_state) 3) (reveal val_pad) (reveal val_m)
                               (SizeT.v $(from)) (SizeT.v $(len)) (UInt64.v $(total))
                               $(state[0U]) $(state[1U]) $(state[2U]) $(state[3U]));
}

/* The state as the 16 bytes of a digest. */
static inline void femu_md5_put(_array const uint32_t *state, _array uint8_t *out)
  _requires(state._length == 4 && out._length == 16)
  _ensures(out._length == 16)
  _ensures(_forall(size_t k, k < 16 ==> (_specint)out[k] == (_specint)_inline_pulse(
                                            FemuMd5.out_byte $(state[0]) $(state[1]) $(state[2]) $(state[3]) (SizeT.v $(k)))))
{
  size_t i = 0U;
  while (i < 4U)
    _invariant(i <= 4U && out._length == 16)
    _invariant(_forall(size_t k, k < 4 * i ==> (_specint)out[k] == (_specint)_inline_pulse(
                                                   FemuMd5.out_byte $(state[0]) $(state[1]) $(state[2]) $(state[3]) (SizeT.v $(k)))))
    _decreases(4U - i)
  {
    uint32_t w = state[i];
    out[4U * i] = (uint8_t)(w % 256U);
    out[4U * i + 1U] = (uint8_t)((w / 256U) % 256U);
    out[4U * i + 2U] = (uint8_t)((w / 65536U) % 256U);
    out[4U * i + 3U] = (uint8_t)(w / 16777216U);
    i = i + 1U;
  }
}

/* The digest of a message of `total` bytes whose whole blocks gave `state` and whose last `len` bytes are at `m + from`. */
static inline void femu_md5_finish(_array const uint32_t *state, _array const uint8_t *m, size_t from, size_t len,
                                   uint64_t total, _array uint8_t *out)
  _requires(state._length == 4 && out._length == 16 && len < 64 && (_specint)from + (_specint)len <= (_specint)m._length)
  _ensures(out._length == 16)
  _ensures(_forall(size_t k, k < 16 ==>
                   (_specint)out[k] == (_specint)_inline_pulse(FemuMd5.finish_byte $(state[0]) $(state[1]) $(state[2]) $(state[3])
                                                                 (reveal val_m) (SizeT.v $(from)) (SizeT.v $(len))
                                                                 (UInt64.v $(total)) (SizeT.v $(k)))))
{
  uint8_t pad[128] = {0U};
  pad[0U] = 0U; /* a write, so that PAL does not pass the constant initializer on */
  femu_md5_pad(pad, m, from, len, total);
  uint32_t s[4] = {0U};
  s[0U] = state[0U];
  s[1U] = state[1U];
  s[2U] = state[2U];
  s[3U] = state[3U];
  femu_md5_last(s, pad, m, from, len, total);
  _ghost_stmt(FemuMd5.finish_bytes $(state[0U]) $(state[1U]) $(state[2U]) $(state[3U]) (reveal val_m) (SizeT.v $(from))
                                   (SizeT.v $(len)) (UInt64.v $(total)) $(s[0U]) $(s[1U]) $(s[2U]) $(s[3U]));
  femu_md5_put(s, out);
}

/* The MD5 digest of the `len` bytes at `m`. */
static inline void femu_md5_digest(_array const uint8_t *m, size_t len, _array uint8_t *out)
  _requires(m._length == len && out._length == 16)
  _ensures(out._length == 16)
  _ensures(_forall(size_t k, k < 16 ==>
                   (_specint)out[k] == (_specint)_inline_pulse(FemuMd5.md5_byte (reveal val_m) (SizeT.v $(k)))))
{
  uint32_t state[4] = {0U};
  state[0U] = 0x67452301U;
  state[1U] = 0xefcdab89U;
  state[2U] = 0x98badcfeU;
  state[3U] = 0x10325476U;
  size_t n = len / 64U;
  femu_md5_blocks(state, m, n);
  _ghost_stmt(FemuMd5.md5_bytes (reveal val_m) (SizeT.v $(n)) $(state[0U]) $(state[1U]) $(state[2U]) $(state[3U]));
  femu_md5_finish(state, m, n * 64U, len % 64U, (uint64_t)len, out);
}

#endif
