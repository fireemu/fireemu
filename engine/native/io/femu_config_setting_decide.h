#ifndef FEMU_CONFIG_SETTING_DECIDE_H
#define FEMU_CONFIG_SETTING_DECIDE_H
/* How one setting of the configuration is read, proved with C-with-PAL (scripts/verify-pal.sh): whether a member is
 * absent, usable or refused, which keyword a text is, and the byte walks over digests and key components.
 * femu_config.c looks the members up, copies the values and writes the messages. */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"
#include "femu_config_decide.h"

/* JSON kinds as femu_json_kind_t numbers them. */
#define FEMU_CONFIG_KIND_NULL 0U
#define FEMU_CONFIG_KIND_BOOL 1U

#define FEMU_CONFIG_MEMBER_ABSENT 0U
#define FEMU_CONFIG_MEMBER_USABLE 1U
#define FEMU_CONFIG_MEMBER_WRONG_KIND 2U
#define FEMU_CONFIG_MEMBER_MISSING 3U

/* A member that must be of kind `want` (not null) when it is there. With `null_absent` a null counts as no member.
 * A member that is not there is absent, or missing when it is `required`. */
static inline uint8_t femu_config_member_state(bool present, uint32_t kind, uint32_t want, bool required,
                                               bool null_absent)
  _requires(want != FEMU_CONFIG_KIND_NULL)
  _ensures(return <= 3)
  _ensures((return == 1) == (present && kind == want))
  _ensures((return == 2) == (present && kind != want && !(null_absent && kind == FEMU_CONFIG_KIND_NULL)))
  _ensures((return == 3) == (required && (!present || (null_absent && kind == FEMU_CONFIG_KIND_NULL))))
{
  if (!present || (null_absent && kind == FEMU_CONFIG_KIND_NULL)) {
    if (required) return FEMU_CONFIG_MEMBER_MISSING;
    return FEMU_CONFIG_MEMBER_ABSENT;
  }
  if (kind != want) return FEMU_CONFIG_MEMBER_WRONG_KIND;
  return FEMU_CONFIG_MEMBER_USABLE;
}

#define FEMU_CONFIG_FLAG_ABSENT 0U
#define FEMU_CONFIG_FLAG_FALSE 1U
#define FEMU_CONFIG_FLAG_TRUE 2U
#define FEMU_CONFIG_FLAG_REFUSED 3U

/* A boolean setting: 0 absent, 1 false, 2 true (the numbers of femu_tristate_t), 3 another kind, null included. */
static inline uint8_t femu_config_flag(bool present, uint32_t kind, bool value)
  _ensures(return <= 3)
  _ensures((return == 0) == !present)
  _ensures((return == 1) == (present && kind == FEMU_CONFIG_KIND_BOOL && !value))
  _ensures((return == 2) == (present && kind == FEMU_CONFIG_KIND_BOOL && value))
{
  if (!present) return FEMU_CONFIG_FLAG_ABSENT;
  if (kind != FEMU_CONFIG_KIND_BOOL) return FEMU_CONFIG_FLAG_REFUSED;
  if (value) return FEMU_CONFIG_FLAG_TRUE;
  return FEMU_CONFIG_FLAG_FALSE;
}

/* Only an explicit request for per-function isolation conflicts with a custom runner.
 * The strict profile can also supply this mode as a default. */
static inline bool femu_config_runner_conflict(bool custom, bool specified, bool per_function)
  _ensures(return == (custom && specified && per_function))
{
  return custom && specified && per_function;
}

#define FEMU_CONFIG_EQ(s, n, w, wn) ((n) == (wn) && _forall(size_t j, j < (n) ==> (s)[j] == (w)[j]))

/* The first of three keywords that the text spells: 0, 1 or 2, and 3 for none. */
static inline uint8_t femu_config_word(_array const uint8_t *s, size_t n, _array const uint8_t *a, size_t an,
                                       _array const uint8_t *b, size_t bn, _array const uint8_t *c, size_t cn)
  _requires(s._length == n && a._length == an && b._length == bn && c._length == cn)
  _ensures(return <= 3)
  _ensures((return == 0) == FEMU_CONFIG_EQ(s, n, a, an))
  _ensures((return == 1) == (!FEMU_CONFIG_EQ(s, n, a, an) && FEMU_CONFIG_EQ(s, n, b, bn)))
  _ensures((return == 2) == (!FEMU_CONFIG_EQ(s, n, a, an) && !FEMU_CONFIG_EQ(s, n, b, bn) && FEMU_CONFIG_EQ(s, n, c, cn)))
{
  if (femu_config_same(s, n, a, an)) return 0U;
  if (femu_config_same(s, n, b, bn)) return 1U;
  if (femu_config_same(s, n, c, cn)) return 2U;
  return 3U;
}

/* A keyword setting whose words from `strict_from` on need the strict profile (0: none does): 0 accepted, 1 no keyword,
 * 2 such a word outside the strict profile. */
static inline uint8_t femu_config_word_refusal(uint32_t word, uint32_t strict_from, bool strict)
  _ensures(return <= 2)
  _ensures((return == 1) == (word >= 3))
  _ensures((return == 2) == (word < 3 && strict_from != 0 && word >= strict_from && !strict))
{
  if (word >= 3U) return 1U;
  if (strict_from != 0U && word >= strict_from && !strict) return 2U;
  return 0U;
}

/* How long a Cloud Tasks name stays taken, in milliseconds, by functions.taskNameReuse: 0 retained for good,
 * 1 immediate, 2 production's hour. */
static inline uint64_t femu_config_task_name_hold(uint32_t word)
  _requires(word <= 2)
  _ensures(return == (word == 0 ? 18446744073709551615ULL : word == 1 ? 0ULL : 3600000ULL))
{
  if (word == 0U) return 18446744073709551615ULL;
  if (word == 1U) return 0ULL;
  return 3600000ULL;
}

/* One entry of functions.clock, by its value's word (below 2: real or virtual) and its key's word: 0 date, 1 tasks,
 * 2 timers, 3 a value that is neither word (reported before the key), 4 an unknown key. */
static inline uint8_t femu_config_clock_entry(uint32_t mode, uint32_t key)
  _ensures(return <= 4)
  _ensures((return == 3) == (mode >= 2))
  _ensures((return == 4) == (mode < 2 && key >= 3))
  _ensures((mode < 2 && key < 3) ==> return == key)
{
  if (mode >= 2U) return 3U;
  if (key >= 3U) return 4U;
  return (uint8_t)key;
}

#define FEMU_CONFIG_HEX_OF(c) ((_specint)(c) - ((c) >= 97 ? 87 : 48))

/* The 32 bytes that a digest of 64 lowercase hexadecimal digits spells. False, with nothing said about `out`, for any
 * other text. */
static inline bool femu_config_digest32(_array const uint8_t *s, size_t len, _array uint8_t *out)
  _requires(s._length == len && out._length == 32)
  _ensures(out._length == 32)
  _ensures(return == (len == 64 && _forall(size_t j, j < len ==> FEMU_CONFIG_LOWER_HEX(s[j]))))
  _ensures(return ==> _forall(size_t j, j < 32 ==> (_specint)out[j] == FEMU_CONFIG_HEX_OF(s[2 * j]) * 16 +
                                                                    FEMU_CONFIG_HEX_OF(s[2 * j + 1])))
{
  if (len != 64U) return false;
  if (!femu_config_lower_hex(s, len)) return false;
  size_t i = 0U;
  while (i < 32U)
    _invariant(s._length == len && len == 64 && out._length == 32 && i <= 32)
    _invariant(_forall(size_t j, j < len ==> FEMU_CONFIG_LOWER_HEX(s[j])))
    _invariant(_forall(size_t j, j < i ==> (_specint)out[j] == FEMU_CONFIG_HEX_OF(s[2 * j]) * 16 +
                                                              FEMU_CONFIG_HEX_OF(s[2 * j + 1])))
    _decreases(32 - i)
  {
    uint8_t high = femu_config_hex_value(s[2U * i]);
    uint8_t low = femu_config_hex_value(s[2U * i + 1U]);
    out[i] = (uint8_t)(high * 16U + low);
    i = i + 1U;
  }
  return true;
}

/* How many zero bytes start a big-endian number: the first byte after them, if any, is not zero. */
static inline size_t femu_config_leading_zeros(_array const uint8_t *s, size_t len)
  _requires(s._length == len)
  _ensures(return <= len)
  _ensures(_forall(size_t j, j < return ==> s[j] == 0))
  _ensures(return < len ==> s[return] != 0)
{
  size_t k = 0U;
  while (k < len && s[k] == 0U)
    _invariant(s._length == len && k <= len)
    _invariant(_forall(size_t j, j < k ==> s[j] == 0))
    _decreases(len - k)
  {
    k = k + 1U;
  }
  return k;
}

/* Whether two Auth override entries name the same project and tenant (an empty tenant is the project itself). */
static inline bool femu_config_same_namespace(_array const uint8_t *project, size_t pn, _array const uint8_t *tenant, size_t tn,
                                              _array const uint8_t *project2, size_t pn2, _array const uint8_t *tenant2,
                                              size_t tn2)
  _requires(project._length == pn && tenant._length == tn && project2._length == pn2 && tenant2._length == tn2)
  _ensures(return == (FEMU_CONFIG_EQ(project, pn, project2, pn2) && FEMU_CONFIG_EQ(tenant, tn, tenant2, tn2)))
{
  if (!femu_config_same(project, pn, project2, pn2)) return false;
  return femu_config_same(tenant, tn, tenant2, tn2);
}

/* What configured OAuth credentials do to eventarc.authentication (`given` when the key is set): 0 nothing, 1 refused
 * because the strict profile needs production, 2 they select production. */
static inline uint8_t femu_config_eventarc_credentials(bool strict, bool given, bool production)
  _ensures(return <= 2)
  _ensures((return == 1) == (strict && given && !production))
  _ensures((return == 2) == (strict && !given))
{
  if (!strict) return 0U;
  if (!given) return 2U;
  if (!production) return 1U;
  return 0U;
}

/* Why an RSA signing key of a JWK set is refused, by the first rule it breaks: 0 accepted, 1 it carries private members,
 * 2 its kty is not RSA, 3 and 5 its alg is not RS256, 4 its use is not sig. An identity provider's key (`idp`) must obey
 * all of them. A custom-token signer's may carry anything else, and its alg only counts when it is text (5). */
static inline uint8_t femu_config_jwk_refusal(bool idp, bool has_private, bool rsa, bool alg_text, bool rs256, bool sig)
  _ensures(return <= 5)
  _ensures((return == 0) == (rsa && (idp ? !has_private && rs256 && sig : !alg_text || rs256)))
  _ensures((return == 1) == (idp && has_private))
  _ensures((return == 2) == (!(idp && has_private) && !rsa))
  _ensures((return == 3) == (idp && !has_private && rsa && !rs256))
  _ensures((return == 5) == (!idp && rsa && alg_text && !rs256))
{
  if (idp && has_private) return 1U;
  if (!rsa) return 2U;
  if (!idp) {
    if (alg_text && !rs256) return 5U;
    return 0U;
  }
  if (!rs256) return 3U;
  if (!sig) return 4U;
  return 0U;
}

/* How the daemon's clock runs, by the word of daemon.clock (0 realtime, 1 frozen, anything else: not given) and whether a
 * start is pinned: 0 from the start on, 1 it stands still, 2 it is the wall clock. Without the word a pinned start stands
 * still. */
static inline uint8_t femu_config_daemon_clock(uint32_t word, bool pinned)
  _ensures(return <= 2)
  _ensures((return == 2) == (word == 0))
  _ensures((return == 1) == (word == 1 || (word >= 2 && pinned)))
{
  if (word == 0U) return 2U;
  if (word == 1U || pinned) return 1U;
  return 0U;
}

static inline uint8_t femu_config_event_mode(
    bool present, uint32_t word, bool scaled)
  _ensures(return ==
    (!present ? 0 :
     word == 0 ? 3 :
     word == 1 ? 1 :
     word == 2 ? 2 :
     word == 3 && scaled ? 4 : 255))
{
  if (!present) return 0U;
  if (word == 0U) return 3U;
  if (word == 1U) return 1U;
  if (word == 2U) return 2U;
  if (word == 3U && scaled) return 4U;
  return 255U;
}

#endif
