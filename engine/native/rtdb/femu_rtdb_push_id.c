#include "femu_rtdb_push_id.h"

/* --- C-with-PAL verified kernels --- */

bool femu_rtdb_push_id_increment_random(_array uint8_t *digits, size_t len) {
  size_t i = len;
  while (i > 0U)
    _invariant(i <= len && digits._length == len)
    _invariant(_forall(size_t k, k < i ==> digits[k] == _old(digits[k])))
    _invariant(_forall(size_t k, (k >= i && k < len) ==> (_old(digits[k]) == 63 && digits[k] == 0)))
    _decreases(i)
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

void femu_rtdb_push_id_stamp_digits(uint64_t time, _array uint8_t *out, size_t out_len) {
  (void)out_len;
  out[0] = (uint8_t)(time / 4398046511104U % 64U);
  out[1] = (uint8_t)(time / 68719476736U % 64U);
  out[2] = (uint8_t)(time / 1073741824U % 64U);
  out[3] = (uint8_t)(time / 16777216U % 64U);
  out[4] = (uint8_t)(time / 262144U % 64U);
  out[5] = (uint8_t)(time / 4096U % 64U);
  out[6] = (uint8_t)(time / 64U % 64U);
  out[7] = (uint8_t)(time % 64U);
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

bool femu_rtdb_push_id_from_state(femu_rtdb_push_id_gen_t *gen, uint64_t last_time, _array const uint8_t *last_random,
                                  uint64_t rng) {
  size_t i = 0U;
  while (i < FEMU_RTDB_PUSH_ID_RANDOM_LEN)
    _invariant(i <= 12 && gen->last_time == _old(gen->last_time) && gen->rng == _old(gen->rng))
    _invariant(_forall(size_t k, k < 12 ==> gen->last_random[k] == _old(gen->last_random[k])))
    _invariant(_forall(size_t k, k < i ==> last_random[k] < 64))
    _decreases(12 - i)
  {
    if (last_random[i] >= 64U) return false;
    i = i + 1U;
  }
  gen->last_time = last_time;
  gen->rng = rng;
  size_t j = 0U;
  while (j < FEMU_RTDB_PUSH_ID_RANDOM_LEN)
    _invariant(j <= 12 && gen->last_time == last_time && gen->rng == rng)
    _invariant(_forall(size_t k, k < j ==> gen->last_random[k] == last_random[k]))
    _decreases(12 - j)
  {
    gen->last_random[j] = last_random[j];
    j = j + 1U;
  }
  return true;
}

/* The character of FEMU_RTDB_PUSH_CHARS at `d`. */
static char push_char(uint8_t d)
  _requires(d < 64)
  _ensures((_specint)return == FEMU_RTDB_PUSH_CHAR(d))
{
  return (char)(d + 45 + (d > 0U ? 2 : 0) + (d > 10U ? 7 : 0) + (d > 36U ? 4 : 0) + (d > 37U ? 1 : 0));
}

void femu_rtdb_push_id_current(const femu_rtdb_push_id_gen_t *gen, _array char *out) {
  const uint64_t time = gen->last_time;
  uint8_t stamp[8] = {0U};
  femu_rtdb_push_id_stamp_digits(time, stamp, 8U);
  out[0] = push_char(stamp[0]);
  out[1] = push_char(stamp[1]);
  out[2] = push_char(stamp[2]);
  out[3] = push_char(stamp[3]);
  out[4] = push_char(stamp[4]);
  out[5] = push_char(stamp[5]);
  out[6] = push_char(stamp[6]);
  out[7] = push_char(stamp[7]);
  size_t i = 0U;
  while (i < FEMU_RTDB_PUSH_ID_RANDOM_LEN)
    _invariant(i <= 12 && out._length == 20 && time == gen->last_time)
    _invariant(FEMU_RTDB_PUSH_TIME_TEXT(out, time))
    _invariant(_forall(size_t k, k < i ==> (_specint)out[k + 8] == FEMU_RTDB_PUSH_CHAR(gen->last_random[k])))
    _decreases(12 - i)
  {
    out[8U + i] = push_char(gen->last_random[i]);
    i = i + 1U;
  }
}

void femu_rtdb_push_id_next(femu_rtdb_push_id_gen_t *gen, uint64_t now_millis, _array char *out) {
  if (now_millis > gen->last_time) {
    gen->last_time = now_millis;
  } else {
    if (femu_rtdb_push_id_increment_random(gen->last_random, FEMU_RTDB_PUSH_ID_RANDOM_LEN)) {
      _assert(_forall(size_t k, k < 12 ==> gen->last_random[k] < 64));
      femu_rtdb_push_id_current(gen, out);
      return;
    }
    gen->last_time = gen->last_time == UINT64_MAX ? 0U : gen->last_time + 1U;
  }
  fresh_random(gen);
  femu_rtdb_push_id_current(gen, out);
}
