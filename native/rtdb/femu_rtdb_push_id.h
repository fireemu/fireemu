#ifndef FEMU_RTDB_PUSH_ID_H
#define FEMU_RTDB_PUSH_ID_H

/* Push ids: the keys `POST` creates (fireemu-core-database/src/push_id.rs).
 *
 * A push id is 20 characters: 8 encode the milliseconds since the epoch, most significant first (the time wraps at
 * 2^48), and 12 are random. Within one millisecond the random part is incremented, so ids sort in creation order; a
 * clock that went back, or an exhausted millisecond, continues from the last id. The randomness comes from a
 * SplitMix64 generator seeded by the session, so a seed reproduces the ids. */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "pal.h"

#define FEMU_RTDB_PUSH_ID_LEN 20U
#define FEMU_RTDB_PUSH_ID_RANDOM_LEN 12U

/* The alphabet, in ascending ASCII order. */
#define FEMU_RTDB_PUSH_CHARS "-0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ_abcdefghijklmnopqrstuvwxyz"

typedef struct {
  uint64_t last_time;
  uint8_t last_random[FEMU_RTDB_PUSH_ID_RANDOM_LEN]; /* each below 64 */
  uint64_t rng;
} femu_rtdb_push_id_gen_t;

/* SplitMix64, as the reference draws random digits: the state moves by the golden-ratio constant and the output is
 * the state mixed (multiplications and shifts modulo 2^64). */
_include_pulse(RtdbSplitMix,
  let step (r: FStar.UInt64.t) : FStar.UInt64.t = FStar.UInt64.add_mod r 0x9E3779B97F4A7C15uL
  let mix (z: FStar.UInt64.t) : FStar.UInt64.t =
    let open FStar.UInt64 in
    let z1 = mul_mod (logxor z (shift_right z 30ul)) 0xBF58476D1CE4E5B9uL in
    let z2 = mul_mod (logxor z1 (shift_right z1 27ul)) 0x94D049BB133111EBuL in
    logxor z2 (shift_right z2 31ul)
  let rec steps (r: FStar.UInt64.t) (n: nat) : Tot FStar.UInt64.t (decreases n) =
    if n = 0 then r else step (steps r (n - 1))
  let digit (r: FStar.UInt64.t) : FStar.UInt8.t = FStar.Int.Cast.uint64_to_uint8 (FStar.UInt64.shift_right (mix r) 58ul)
  let steps_succ (r: FStar.UInt64.t) (n: nat) : Lemma (steps r (n + 1) == step (steps r n)) [SMTPat (steps r (n + 1))] = ()
  let digit_lt_64 (r: FStar.UInt64.t) : Lemma (FStar.UInt8.v (digit r) < 64) [SMTPat (digit r)] =
    FStar.UInt.shift_right_value_lemma #64 (FStar.UInt64.v (mix r)) 58;
    FStar.Math.Lemmas.lemma_div_lt_nat (FStar.UInt64.v (mix r)) 64 58;
    assert_norm (pow2 6 == 64);
    assert_norm (pow2 8 == 256);
    FStar.Math.Lemmas.small_mod (FStar.UInt64.v (FStar.UInt64.shift_right (mix r) 58ul)) 256
  let next_digit (r0: FStar.UInt64.t) (n: nat) (z: FStar.UInt64.t)
    : Lemma (requires z == mix (step (steps r0 n)))
            (ensures (FStar.Int.Cast.uint64_to_uint8 (FStar.UInt64.shift_right z 58ul) == digit (steps r0 (n + 1)))
                     /\ (FStar.UInt8.v (digit (steps r0 (n + 1))) < 64) /\ (step (steps r0 n) == steps r0 (n + 1))) =
    digit_lt_64 (steps r0 (n + 1))
); /* (the `;` ends the block for scripts/check-proved-c.py) */

uint64_t femu_rtdb_split_mix(femu_rtdb_push_id_gen_t *gen)
  _ensures((_Bool)_inline_pulse($(gen->rng) = RtdbSplitMix.step $(_old(gen->rng))))
  _ensures((_Bool)_inline_pulse($(return) = RtdbSplitMix.mix $(gen->rng)))
  _ensures(gen->last_time == _old(gen->last_time))
  _ensures((_Bool)_inline_pulse(Seq.equal $(gen->last_random) $(_old(gen->last_random))));

/* --- C-with-PAL kernels --- */

/* Adds one to the random digits (base 64, last digit least significant): the last digit below 63 goes up by one and
 * the 63s after it become 0. False when every digit was already 63 (all digits are then 0). */
bool femu_rtdb_push_id_increment_random(_array uint8_t *digits, size_t len)
  _requires(digits._length == len)
  _requires(_forall(size_t k, k < len ==> digits[k] < 64))
  _ensures(digits._length == len)
  _ensures(_forall(size_t k, k < len ==> digits[k] < 64))
  _ensures(!return ==> _forall(size_t k, k < len ==> (_old(digits[k]) == 63 && digits[k] == 0)))
  _ensures(return ==> _exists(size_t i, i < len && (_specint)digits[i] == (_specint)_old(digits[i]) + 1 &&
                                        _forall(size_t k, k < i ==> digits[k] == _old(digits[k])) &&
                                        _forall(size_t k, (k > i && k < len) ==> (_old(digits[k]) == 63 && digits[k] == 0))));

/* The 8 alphabet indices of `time`, most significant first (`time` modulo 2^48). */
#define FEMU_RTDB_PUSH_STAMP(out, time) \
  ((_specint)out[0] == (_specint)time / 4398046511104 % 64 && (_specint)out[1] == (_specint)time / 68719476736 % 64 && \
   (_specint)out[2] == (_specint)time / 1073741824 % 64 && (_specint)out[3] == (_specint)time / 16777216 % 64 && \
   (_specint)out[4] == (_specint)time / 262144 % 64 && (_specint)out[5] == (_specint)time / 4096 % 64 && \
   (_specint)out[6] == (_specint)time / 64 % 64 && (_specint)out[7] == (_specint)time % 64)
void femu_rtdb_push_id_stamp_digits(uint64_t time, _array uint8_t *out, size_t out_len)
  _requires(out._length == out_len && out_len == 8)
  _ensures(out._length == out_len && FEMU_RTDB_PUSH_STAMP(out, time));

/* The character of alphabet index `d` (below 64) of FEMU_RTDB_PUSH_CHARS, as a number. */
#define FEMU_RTDB_PUSH_CHAR(d) \
  ((_specint)(d) + 45 + ((d) > 0 ? 2 : 0) + ((d) > 10 ? 7 : 0) + ((d) > 36 ? 4 : 0) + ((d) > 37 ? 1 : 0))
/* Whether `out[0..8)` is the text of `time`, and `out[0..20)` the id of `time` and `random`. */
#define FEMU_RTDB_PUSH_TIME_TEXT(out, time) \
  ((_specint)out[0] == FEMU_RTDB_PUSH_CHAR((_specint)time / 4398046511104 % 64) && \
   (_specint)out[1] == FEMU_RTDB_PUSH_CHAR((_specint)time / 68719476736 % 64) && \
   (_specint)out[2] == FEMU_RTDB_PUSH_CHAR((_specint)time / 1073741824 % 64) && \
   (_specint)out[3] == FEMU_RTDB_PUSH_CHAR((_specint)time / 16777216 % 64) && \
   (_specint)out[4] == FEMU_RTDB_PUSH_CHAR((_specint)time / 262144 % 64) && \
   (_specint)out[5] == FEMU_RTDB_PUSH_CHAR((_specint)time / 4096 % 64) && \
   (_specint)out[6] == FEMU_RTDB_PUSH_CHAR((_specint)time / 64 % 64) && \
   (_specint)out[7] == FEMU_RTDB_PUSH_CHAR((_specint)time % 64))
#define FEMU_RTDB_PUSH_TEXT(out, time, random) \
  (FEMU_RTDB_PUSH_TIME_TEXT(out, time) && \
   _forall(size_t j, j < 12 ==> (_specint)out[j + 8] == FEMU_RTDB_PUSH_CHAR(random[j])))

/* --- Generator API --- */

/* A generator whose random characters come from `seed` (`PushIdGenerator::new`). */
void femu_rtdb_push_id_init(femu_rtdb_push_id_gen_t *gen, uint64_t seed)
  _ensures(gen->last_time == 0 && gen->rng == seed)
  _ensures(_forall(size_t k, k < 12 ==> gen->last_random[k] == 0));

/* A generator that last produced an id at `last_time` with `last_random` (each digit below 64). False (and `*gen`
 * untouched) when a digit is 64 or more. */
bool femu_rtdb_push_id_from_state(femu_rtdb_push_id_gen_t *gen, uint64_t last_time, _array const uint8_t *last_random,
                                  uint64_t rng)
  _requires(last_random._length == 12)
  _ensures(return == _forall(size_t k, k < 12 ==> last_random[k] < 64))
  _ensures(return ==> (gen->last_time == last_time && gen->rng == rng &&
                       _forall(size_t k, k < 12 ==> gen->last_random[k] == last_random[k])))
  _ensures(!return ==> (gen->last_time == _old(gen->last_time) && gen->rng == _old(gen->rng) &&
                        _forall(size_t k, k < 12 ==> gen->last_random[k] == _old(gen->last_random[k]))));

/* The id the generator produced last, in `out[0..20)` (not NUL-terminated). */
void femu_rtdb_push_id_current(const femu_rtdb_push_id_gen_t *gen, _array char *out)
  _requires(out._length == 20)
  _requires(_forall(size_t k, k < 12 ==> gen->last_random[k] < 64))
  _ensures(out._length == 20 && FEMU_RTDB_PUSH_TEXT(out, gen->last_time, gen->last_random));

/* Whether every digit was 63. */
#define FEMU_RTDB_PUSH_OLD_63(gen) _forall(size_t k, k < 12 ==> _old(gen->last_random[k]) == 63)
/* The next id at `now_millis`, in `out[0..20)`: at a later time, that time and fresh digits; otherwise the last time
 * with the digits plus one, or the millisecond after it (modulo 2^64, as the reference's release build wraps) with
 * fresh digits once every digit is 63. */
void femu_rtdb_push_id_next(femu_rtdb_push_id_gen_t *gen, uint64_t now_millis, _array char *out)
  _requires(out._length == 20)
  _requires(_forall(size_t k, k < 12 ==> gen->last_random[k] < 64))
  _ensures(out._length == 20 && FEMU_RTDB_PUSH_TEXT(out, gen->last_time, gen->last_random))
  _ensures(_forall(size_t k, k < 12 ==> gen->last_random[k] < 64))
  _ensures(now_millis > _old(gen->last_time) ==> gen->last_time == now_millis)
  _ensures((now_millis <= _old(gen->last_time) && FEMU_RTDB_PUSH_OLD_63(gen)) ==>
           (_specint)gen->last_time == ((_specint)_old(gen->last_time) + 1) % 18446744073709551616)
  _ensures((now_millis <= _old(gen->last_time) && !FEMU_RTDB_PUSH_OLD_63(gen)) ==>
           (gen->last_time == _old(gen->last_time) && gen->rng == _old(gen->rng) &&
            _exists(size_t i, i < 12 && (_specint)gen->last_random[i] == (_specint)_old(gen->last_random[i]) + 1 &&
                                  _forall(size_t k, k < i ==> gen->last_random[k] == _old(gen->last_random[k])) &&
                                  _forall(size_t k, (k > i && k < 12) ==>
                                                        (_old(gen->last_random[k]) == 63 && gen->last_random[k] == 0)))))
  _ensures((now_millis > _old(gen->last_time) || FEMU_RTDB_PUSH_OLD_63(gen)) ==>
           (_Bool)_inline_pulse($(gen->rng) = RtdbSplitMix.steps $(_old(gen->rng)) 12))
  _ensures((now_millis > _old(gen->last_time) || FEMU_RTDB_PUSH_OLD_63(gen)) ==>
           (_Bool)_inline_pulse(Seq.length $(gen->last_random) = 12 /\ (forall (k: nat). k < 12 ==>
             Seq.index $(gen->last_random) k = RtdbSplitMix.digit (RtdbSplitMix.steps $(_old(gen->rng)) (k + 1)))));

#endif
