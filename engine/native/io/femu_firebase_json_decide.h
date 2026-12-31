#ifndef FEMU_FIREBASE_JSON_DECIDE_H
#define FEMU_FIREBASE_JSON_DECIDE_H
/* Decisions of the firebase.json and .firebaserc readers over scalars and bytes, proved with C-with-PAL
 * (scripts/verify-pal.sh). femu_firebase_json.c keeps the JSON walking, inet_pton and the messages. */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* Reject parent components at either end as well as between separators. */
#define FBJ_BAD_REFERENCE(s,i,n) (s[i] == 92 || s[i] == 58 || (s[i] == 46 && (i == 0 || s[i-1] == 47) && n-i >= 2 && s[i+1] == 46 && (n-i == 2 || s[i+2] == 47)))
static inline bool femu_fbj_relative_template(_array const uint8_t *s, size_t n)
  _requires(n <= s._length)
  _ensures(return == (n > 0 && s[0] != 47 && _forall(size_t j, j < n ==> !FBJ_BAD_REFERENCE(s,j,n))))
{
  if (!n || s[0] == 47U) return false;
  size_t i = 0U;
  while (i < n)
    _invariant(i <= n && n <= s._length && n > 0 && s[0] != 47)
    _invariant(_forall(size_t j, j < i ==> !FBJ_BAD_REFERENCE(s,j,n)))
    _decreases(n - i)
  {
    if (FBJ_BAD_REFERENCE(s,i,n)) return false;
    i++;
  }
  return true;
}
#undef FBJ_BAD_REFERENCE

/* States: outside, string, escape, line, block opener, block, block star, closing slash. */
static inline uint8_t femu_fbj_step(uint8_t state, uint8_t ch, uint8_t next)
  _requires(state <= 7)
  _ensures(return <= 7)
  _ensures(state == 1 && ch == 92 ==> return == 2)
  _ensures(state == 2 ==> return == 1)
  _ensures(state == 0 && ch == 47 && next == 47 ==> return == 3)
  _ensures(state == 0 && ch == 47 && next == 42 ==> return == 4)
  _ensures(state == 6 && ch == 47 ==> return == 7)
{
  if (state == 1U) return ch == 92U ? 2U : ch == 34U ? 0U : 1U;
  if (state == 2U) return 1U;
  if (state == 3U) return ch == 10U || ch == 13U ? 0U : 3U;
  if (state == 4U) return 5U;
  if (state == 6U && ch == 47U) return 7U;
  if (state == 5U || state == 6U) return ch == 42U ? 6U : 5U;
  if (ch == 47U && next == 47U) return 3U;
  if (ch == 47U && next == 42U) return 4U;
  return ch == 34U ? 1U : 0U;
}

/* Mask comments in place. Return the final scanner state for unterminated blocks. */
static inline uint8_t femu_fbj_mask(_array uint8_t *s, size_t len)
  _requires(s._length == len)
  _ensures(return <= 7)
  _ensures(len == 0 ==> return == 0)
  _ensures(_forall(size_t k, k < len ==> (s[k] == _old(s[k]) || (s[k] == 32 && _old(s[k]) != 10 && _old(s[k]) != 13))))
{
  size_t i = 0U;
  uint8_t state = 0U;
  while (i < len)
    _invariant(s._length == len && i <= len && state <= 7)
    _invariant(i == 0 ==> state == 0)
    _invariant(_forall(size_t k, k < len ==> (s[k] == _old(s[k]) || (k < i && s[k] == 32 && _old(s[k]) != 10 && _old(s[k]) != 13))))
    _decreases(len - i)
  {
    uint8_t ch = s[i];
    uint8_t next = 0U;
    if (i + 1U < len) next = s[i + 1U];
    if (i == 0U && len >= 3U && ch == 239U && next == 187U && s[2] == 191U) {
      s[0] = 32U;
      s[1] = 32U;
      s[2] = 32U;
      i = 3U;
      continue;
    }
    state = femu_fbj_step(state, ch, next);
    if (state >= 3U && ch != 10U && ch != 13U) s[i] = 32U;
    i = i + 1U;
  }
  return state;
}

/* JSON kinds as femu_json_kind_t numbers them. */
#define FEMU_FBJ_KIND_ARRAY 5
#define FEMU_FBJ_KIND_OBJECT 6

/* The shape of a section that is an object or an array of entries: 0 absent, 1 one object, 2 an array, 3 neither. */
static inline uint8_t femu_fbj_section(bool present, uint32_t kind)
  _ensures(return <= 3)
  _ensures((return == 0) == !present)
  _ensures((return == 1) == (present && kind == 6))
  _ensures((return == 2) == (present && kind == 5))
{
  if (!present) return 0U;
  if (kind == 6U) return 1U;
  if (kind == 5U) return 2U;
  return 3U;
}

/* A loopback spelling of `emulators.<name>.host`: 1 for `127.0.0.1`, 2 for `::1` or `[::1]`, 3 for `localhost` (both
 * families), 0 for anything else. */
#define FEMU_FBJ_LOCALHOST(v) ((v)[0] == 108 && (v)[1] == 111 && (v)[2] == 99 && (v)[3] == 97 && (v)[4] == 108 && \
  (v)[5] == 104 && (v)[6] == 111 && (v)[7] == 115 && (v)[8] == 116)
#define FEMU_FBJ_V4_LOOPBACK(v) ((v)[0] == 49 && (v)[1] == 50 && (v)[2] == 55 && (v)[3] == 46 && (v)[4] == 48 && \
  (v)[5] == 46 && (v)[6] == 48 && (v)[7] == 46 && (v)[8] == 49)
#define FEMU_FBJ_V6_LOOPBACK(v, at) ((v)[at] == 58 && (v)[(at) + 1] == 58 && (v)[(at) + 2] == 49)
static inline uint8_t femu_fbj_loopback(_array const uint8_t *v, size_t len)
  _requires(v._length == len)
  _ensures(return <= 3)
  _ensures((return == 1) == (len == 9 && FEMU_FBJ_V4_LOOPBACK(v)))
  _ensures((return == 3) == (len == 9 && FEMU_FBJ_LOCALHOST(v)))
  _ensures((return == 2) == ((len == 3 && FEMU_FBJ_V6_LOOPBACK(v, 0)) ||
                             (len == 5 && v[0] == 91 && FEMU_FBJ_V6_LOOPBACK(v, 1) && v[4] == 93)))
{
  if (len == 9U) {
    if (v[0] == 108U && v[1] == 111U && v[2] == 99U && v[3] == 97U && v[4] == 108U && v[5] == 104U && v[6] == 111U &&
        v[7] == 115U && v[8] == 116U) return 3U;
    if (v[0] == 49U && v[1] == 50U && v[2] == 55U && v[3] == 46U && v[4] == 48U && v[5] == 46U && v[6] == 48U &&
        v[7] == 46U && v[8] == 49U) return 1U;
    return 0U;
  }
  if (len == 3U && v[0] == 58U && v[1] == 58U && v[2] == 49U) return 2U;
  if (len == 5U && v[0] == 91U && v[1] == 58U && v[2] == 58U && v[3] == 49U && v[4] == 93U) return 2U;
  return 0U;
}

/* Whether an emulator is a product (it may leave loopback): every name but `hub`, `ui`, `logging` and `hosting`. */
static inline bool femu_fbj_product(_array const uint8_t *n, size_t len)
  _requires(n._length == len)
  _ensures(return == !((len == 3 && n[0] == 104 && n[1] == 117 && n[2] == 98) ||
                       (len == 2 && n[0] == 117 && n[1] == 105) ||
                       (len == 7 && n[0] == 108 && n[1] == 111 && n[2] == 103 && n[3] == 103 && n[4] == 105 &&
                        n[5] == 110 && n[6] == 103) ||
                       (len == 7 && n[0] == 104 && n[1] == 111 && n[2] == 115 && n[3] == 116 && n[4] == 105 &&
                        n[5] == 110 && n[6] == 103)))
{
  if (len == 3U && n[0] == 104U && n[1] == 117U && n[2] == 98U) return false;
  if (len == 2U && n[0] == 117U && n[1] == 105U) return false;
  if (len == 7U && n[0] == 108U && n[1] == 111U && n[2] == 103U && n[3] == 103U && n[4] == 105U && n[5] == 110U &&
      n[6] == 103U) return false;
  if (len == 7U && n[0] == 104U && n[1] == 111U && n[2] == 115U && n[3] == 116U && n[4] == 105U && n[5] == 110U &&
      n[6] == 103U) return false;
  return true;
}

/* The address text of a non-loopback host: without one pair of enclosing brackets, starting at `*from` and `*n` bytes
 * long. The answer is whether it fits a buffer of `cap` bytes with its NUL and holds no NUL byte. */
static inline bool femu_fbj_host_text(_array const uint8_t *v, size_t len, size_t cap, _out size_t *from, _out size_t *n)
  _requires(v._length == len)
  _ensures((len >= 2 && v[0] == 91 && v[len - 1] == 93) ==> (*from == 1 && *n == len - 2))
  _ensures(!(len >= 2 && v[0] == 91 && v[len - 1] == 93) ==> (*from == 0 && *n == len))
  _ensures(return == (*n > 0 && *n < cap && _forall(size_t j, j < *n ==> v[*from + j] != 0)))
{
  *from = 0U;
  *n = len;
  if (len >= 2U && v[0] == 91U && v[len - 1U] == 93U) {
    *from = 1U;
    *n = len - 2U;
  }
  size_t at = *from;
  size_t m = *n;
  if (m == 0U || m >= cap) return false;
  size_t j = 0U;
  while (j < m)
    _invariant(v._length == len && at == *from && m == *n && at + m <= len && j <= m)
    _invariant((len >= 2 && v[0] == 91 && v[len - 1] == 93) ==> (*from == 1 && *n == len - 2))
    _invariant(!(len >= 2 && v[0] == 91 && v[len - 1] == 93) ==> (*from == 0 && *n == len))
    _invariant(_forall(size_t k, k < j ==> v[at + k] != 0))
    _decreases(m - j)
  {
    if (v[at + j] == 0U) return false;
    j = j + 1U;
  }
  return true;
}

/* Whether a parsed non-loopback address may be bound: Auth also serves the control API, so it binds only the
 * unspecified address (0.0.0.0 or ::); the other products take any address. */
static inline bool femu_fbj_bind_ok(bool auth, bool v4, bool v4_any, bool v6_any)
  _ensures(return == (!auth || (v4 ? v4_any : v6_any)))
{
  if (!auth) return true;
  if (v4) return v4_any;
  return v6_any;
}

/* Where a relative path joins its base directory: the answer is whether `<base>[/]<value>` and its NUL fit `cap`
 * bytes; `*at` is where the value starts (0 for an absolute value, else the base and one `/` unless the base is empty
 * or already ends with one). */
static inline bool femu_fbj_join(bool absolute, size_t base_len, bool base_slash, size_t value_len, size_t cap,
                                 _out size_t *at)
  _ensures(return == ((absolute || base_len < cap) &&
                      (_specint)(absolute ? 0 : base_len + ((base_len > 0 && !base_slash) ? 1 : 0)) + (_specint)value_len <
                      (_specint)cap))
  _ensures(return ==> *at == (absolute ? 0 : base_len + ((base_len > 0 && !base_slash) ? 1 : 0)))
{
  *at = 0U;
  size_t n = 0U;
  if (!absolute) {
    if (base_len >= cap) return false;
    n = base_len;
    if (base_len > 0U && !base_slash) n = base_len + 1U;
  }
  if (value_len >= cap - n) return false;
  *at = n;
  return true;
}

/* A `.firebaserc` deploy target link for one hosting site: 0 linked to one non-empty site name, 1 not configured (no
 * array), 2 linked to `count` sites instead of one, 3 the site name is not a non-empty string. */
static inline uint8_t femu_fbj_target_link(bool is_array, size_t count, bool first_string, size_t first_len)
  _ensures(return <= 3)
  _ensures((return == 1) == !is_array)
  _ensures((return == 2) == (is_array && count != 1))
  _ensures((return == 3) == (is_array && count == 1 && !(first_string && first_len > 0)))
{
  if (!is_array) return 1U;
  if (count != 1U) return 2U;
  if (!first_string || first_len == 0U) return 3U;
  return 0U;
}

/* A scope name (a database target, instance or Storage target) that fits a field of `cap` bytes with its NUL, holds no
 * control character, and is not empty unless `may_be_empty`. */
static inline bool femu_fbj_scope_name(_array const uint8_t *s, size_t len, size_t cap, bool may_be_empty)
  _requires(s._length == len)
  _ensures(return == (len < cap && (may_be_empty || len > 0) &&
                      !_exists(size_t j, j < len && (s[j] < 32 || s[j] == 127))))
{
  if (len >= cap || (!may_be_empty && len == 0U)) return false;
  size_t j = 0U;
  while (j < len)
    _invariant(s._length == len && j <= len)
    _invariant(!_exists(size_t k, k < j && (s[k] < 32 || s[k] == 127)))
    _decreases(len - j)
  {
    if (s[j] < 32U || s[j] == 127U) return false;
    j = j + 1U;
  }
  return true;
}

/* The wording of a config discovery warning for a project file action (femu_project_selection.h: 0 absent, 2 the
 * directory cannot be inspected, 3 the directory is writable, other values a writable file): bit 1 the warning names
 * the .firebaserc beside the directory, bit 2 that name needs a `/` (the directory is not `/`); the reason is
 * `return / 4`: 0 a writable file that is not searched, 1 an uninspectable directory, 2 a writable directory, 3 a
 * writable file. */
static inline uint8_t femu_fbj_discovery(uint32_t action, bool root)
  _ensures((return % 2 == 1) == (action != 0))
  _ensures(((return / 2) % 2 == 1) == (action != 0 && !root))
  _ensures(return / 4 == (action == 0 ? 0 : action == 2 ? 1 : action == 3 ? 2 : 3))
{
  if (action == 0U) return 0U;
  uint8_t why = 12U;
  if (action == 2U) why = 4U;
  else if (action == 3U) why = 8U;
  if (root) return (uint8_t)(why + 1U);
  return (uint8_t)(why + 3U);
}

#endif
