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

#ifndef C2PULSE

#include <string.h>

static const char kPushChars[] = FEMU_RTDB_PUSH_CHARS;

void femu_rtdb_push_id_init(femu_rtdb_push_id_gen_t *gen, uint64_t seed) {
  gen->last_time = 0U;
  memset(gen->last_random, 0, sizeof(gen->last_random));
  gen->rng = seed;
}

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


static void fresh_random(femu_rtdb_push_id_gen_t *gen) {
  for (size_t i = 0U; i < FEMU_RTDB_PUSH_ID_RANDOM_LEN; i++) {
    /* The top six bits of a SplitMix64 output. */
    gen->last_random[i] = (uint8_t)(femu_rtdb_split_mix(gen) >> 58);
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
