#include "femu_rtdb_push_id.h"

/* --- C-with-PAL verified kernels --- */

bool femu_rtdb_push_id_increment_random(_array uint8_t *digits, size_t len)
  _requires(digits._length == len)
  _requires(_forall(size_t k, k < len ==> digits[k] < 64))
  _ensures(digits._length == len)
  _ensures(_forall(size_t k, k < len ==> digits[k] < 64))
  _ensures(!return ==> _forall(size_t k, k < len ==> digits[k] == 0))
{
  size_t i = len;
  while (i > 0U)
    _invariant(i <= len && digits._length == len)
    _invariant(_forall(size_t k, k < len ==> digits[k] < 64))
    _invariant(_forall(size_t k, (k >= i && k < len) ==> digits[k] == 0))
  {
    i = i - 1U;
    if (digits[i] >= 63U) {
      digits[i] = 0U;
    } else {
      digits[i] = (uint8_t)(digits[i] + 1U);
      return true;
    }
  }
  return false;
}

void femu_rtdb_push_id_stamp_digits(uint64_t time, _array uint8_t *out, size_t out_len)
  _requires(out._length == out_len && out_len == 8)
  _ensures(out._length == out_len)
  _ensures(_forall(size_t k, k < 8 ==> out[k] < 64))
{
  uint64_t rest = time;
  size_t i = out_len;
  while (i > 0U)
    _invariant(i <= 8 && out._length == out_len && out_len == 8)
    _invariant(_forall(size_t k, (k >= i && k < 8) ==> out[k] < 64))
  {
    i = i - 1U;
    out[i] = (uint8_t)(rest % 64U);
    rest = rest / 64U;
  }
}

uint64_t femu_rtdb_split_mix(femu_rtdb_push_id_gen_t *gen) {
  gen->rng += 0x9E3779B97F4A7C15ULL;
  uint64_t z = gen->rng;
  z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
  z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
  return z ^ (z >> 31);
}

void femu_rtdb_push_id_init(femu_rtdb_push_id_gen_t *gen, uint64_t seed) {
  gen->last_time = 0U;
  gen->rng = seed;
  size_t i = 0U;
  while (i < FEMU_RTDB_PUSH_ID_RANDOM_LEN)
    _invariant(i <= 12 && gen->last_time == 0 && gen->rng == seed)
    _invariant(_forall(size_t k, k < i ==> gen->last_random[k] == 0))
    _decreases(12 - i)
  {
    gen->last_random[i] = 0U;
    i = i + 1U;
  }
}

/* Twelve fresh digits: digit `k` is the top six bits of the SplitMix64 output after `k + 1` steps from the state, which
 * ends twelve steps on (each digit below 64, as femu_rtdb_push_id_increment_random requires). */
static void fresh_random(femu_rtdb_push_id_gen_t *gen)
  _ensures((_Bool)_inline_pulse($(gen->rng) = RtdbSplitMix.steps $(_old(gen->rng)) 12))
  _ensures((_Bool)_inline_pulse(Seq.length $(gen->last_random) = 12 /\ (forall (k: nat). k < 12 ==>
             Seq.index $(gen->last_random) k = RtdbSplitMix.digit (RtdbSplitMix.steps $(_old(gen->rng)) (k + 1)))))
  _ensures(_forall(size_t k, k < 12 ==> gen->last_random[k] < 64))
  _ensures(gen->last_time == _old(gen->last_time))
{
  const uint64_t start = gen->rng; /* (ghost: names the old state inside the loop) */
  (void)start;
  size_t i = 0U;
  while (i < FEMU_RTDB_PUSH_ID_RANDOM_LEN)
    _invariant(i <= 12 && gen->last_time == _old(gen->last_time) && start == _old(gen->rng))
    _invariant((_Bool)_inline_pulse($(gen->rng) = RtdbSplitMix.steps $(_old(gen->rng)) (SizeT.v $(i))))
    _invariant(_forall(size_t k, k < i ==> gen->last_random[k] < 64))
    _invariant((_Bool)_inline_pulse(Seq.length $(gen->last_random) = 12 /\ (forall (k: nat). k < SizeT.v $(i) ==>
                 Seq.index $(gen->last_random) k = RtdbSplitMix.digit (RtdbSplitMix.steps $(_old(gen->rng)) (k + 1)))))
    _decreases(12 - i)
  {
    /* The top six bits of a SplitMix64 output. */
    uint64_t mixed = femu_rtdb_split_mix(gen);
    _ghost_stmt(RtdbSplitMix.next_digit $(start) (SizeT.v $(i)) $(mixed));
    gen->last_random[i] = (uint8_t)(mixed >> 58);
    i = i + 1U;
  }
}

#ifndef C2PULSE

#include <string.h>

static const char kPushChars[] = FEMU_RTDB_PUSH_CHARS;

bool femu_rtdb_push_id_from_state(femu_rtdb_push_id_gen_t *gen, uint64_t last_time,
                                  const uint8_t last_random[FEMU_RTDB_PUSH_ID_RANDOM_LEN], uint64_t rng) {
  for (size_t i = 0U; i < FEMU_RTDB_PUSH_ID_RANDOM_LEN; i++) {
    if (last_random[i] >= 64U) {
      return false;
    }
  }
  gen->last_time = last_time;
  memcpy(gen->last_random, last_random, FEMU_RTDB_PUSH_ID_RANDOM_LEN);
  gen->rng = rng;
  return true;
}

void femu_rtdb_push_id_current(const femu_rtdb_push_id_gen_t *gen, char out[FEMU_RTDB_PUSH_ID_LEN]) {
  uint8_t stamp[8];
  femu_rtdb_push_id_stamp_digits(gen->last_time, stamp, 8U);
  for (size_t i = 0U; i < 8U; i++) {
    out[i] = kPushChars[stamp[i]];
  }
  for (size_t i = 0U; i < FEMU_RTDB_PUSH_ID_RANDOM_LEN; i++) {
    out[8U + i] = kPushChars[gen->last_random[i] & 63U];
  }
}


void femu_rtdb_push_id_next(femu_rtdb_push_id_gen_t *gen, uint64_t now_millis, char out[FEMU_RTDB_PUSH_ID_LEN]) {
  if (now_millis > gen->last_time) {
    gen->last_time = now_millis;
    fresh_random(gen);
  } else if (!femu_rtdb_push_id_increment_random(gen->last_random, FEMU_RTDB_PUSH_ID_RANDOM_LEN)) {
    /* Unsigned: the reference's release build wraps at 2^64 the same way. */
    gen->last_time += 1U;
    fresh_random(gen);
  }
  femu_rtdb_push_id_current(gen, out);
}

#endif
