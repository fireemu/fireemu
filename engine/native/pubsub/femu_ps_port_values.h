#ifndef FEMU_PS_PORT_VALUES_H
#define FEMU_PS_PORT_VALUES_H

#include "femu_clock.h"
#include "femu_conn_ref.h"
#include "femu_ps_numbers.h"
#include "femu_ps_port_rules.h"

static inline int64_t i128_to_i64(femu_i128_t v)
  _ensures((_specint)return == (FEMU_PS_I128(v.hi, v.lo) > 9223372036854775807 ? 9223372036854775807 :
                                (FEMU_PS_I128(v.hi, v.lo) < -9223372036854775808 ? -9223372036854775808 : FEMU_PS_I128(v.hi, v.lo))))
{
  return femu_ps_i128_clamp(v.hi, v.lo);
}

static inline bool same_conn(femu_conn_ref_t a, femu_conn_ref_t b)
  _ensures(return == (a.index == b.index && a.gen == b.gen))
{
  return femu_ps_same_conn(a.index, a.gen, b.index, b.gen);
}

static inline bool ps_neg_alive(int64_t armed_at_ns, int64_t now_ns)
  _ensures(return == (now_ns >= armed_at_ns && (_specint)now_ns - (_specint)armed_at_ns < 10350000000))
{
  return femu_ps_neg_alive(armed_at_ns, now_ns);
}

#endif
