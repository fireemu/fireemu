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
); /* (the `;` ends the block for scripts/check-proved-c.py) */

uint64_t femu_rtdb_split_mix(femu_rtdb_push_id_gen_t *gen)
  _ensures((_Bool)_inline_pulse($(gen->rng) = RtdbSplitMix.step $(_old(gen->rng))))
  _ensures((_Bool)_inline_pulse($(return) = RtdbSplitMix.mix $(gen->rng)));

/* --- C-with-PAL kernels --- */

/* Adds one to the random digits (base 64, last digit least significant); false when every digit was already 63
 * (all digits are then 0). */
bool femu_rtdb_push_id_increment_random(_array uint8_t *digits, size_t len)
  _requires(digits._length == len)
  _requires(_forall(size_t k, k < len ==> digits[k] < 64))
  _ensures(digits._length == len)
  _ensures(_forall(size_t k, k < len ==> digits[k] < 64))
  _ensures(!return ==> _forall(size_t k, k < len ==> digits[k] == 0));

/* The 8 alphabet indices of `time`, most significant first (`time` modulo 2^48). */
void femu_rtdb_push_id_stamp_digits(uint64_t time, _array uint8_t *out, size_t out_len)
  _requires(out._length == out_len && out_len == 8)
  _ensures(out._length == out_len)
  _ensures(_forall(size_t k, k < 8 ==> out[k] < 64));

/* --- Generator API --- */

/* A generator whose random characters come from `seed` (`PushIdGenerator::new`). */
void femu_rtdb_push_id_init(femu_rtdb_push_id_gen_t *gen, uint64_t seed);

/* A generator that last produced an id at `last_time` with `last_random` (each digit below 64). False (and `*gen`
 * untouched) when a digit is 64 or more. */
bool femu_rtdb_push_id_from_state(femu_rtdb_push_id_gen_t *gen, uint64_t last_time,
                                  const uint8_t last_random[FEMU_RTDB_PUSH_ID_RANDOM_LEN], uint64_t rng);

/* The id the generator produced last, in `out[0..20)` (not NUL-terminated). */
void femu_rtdb_push_id_current(const femu_rtdb_push_id_gen_t *gen, char out[FEMU_RTDB_PUSH_ID_LEN]);

/* The next id at `now_millis`, in `out[0..20)`. */
void femu_rtdb_push_id_next(femu_rtdb_push_id_gen_t *gen, uint64_t now_millis, char out[FEMU_RTDB_PUSH_ID_LEN]);

#endif
