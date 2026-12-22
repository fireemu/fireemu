#ifndef FEMU_AUTHCFG_AC_ORDER_H
#define FEMU_AUTHCFG_AC_ORDER_H

#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
#include "pal.h"

/* Byte order of the service labels: app-check, auth, firestore, functions, storage, unknown. */
static inline uint8_t femu_authcfg_ac_service_rank(uint8_t service)
  _ensures(return == (service == 4 ? 0 : (service == 0 ? 1 : (service == 1 ? 2 : (service == 3 ? 3 : (service == 2 ? 4 : 5))))))
{
  if (service == 4U) return 0U;
  if (service == 0U) return 1U;
  if (service == 1U) return 2U;
  if (service == 3U) return 3U;
  if (service == 2U) return 4U;
  return 5U;
}

typedef struct {
  size_t at;
  int32_t order;
} femu_authcfg_ac_label_order_t;

/* Compare bounded C strings as unsigned bytes. The first unequal byte or first common terminator decides. */
static inline femu_authcfg_ac_label_order_t femu_authcfg_ac_label_order(_array const uint8_t *a, _array const uint8_t *b, size_t cap)
  _requires(cap <= a._length && cap <= b._length)
  _ensures(return.at <= cap)
  _ensures(_forall(size_t k, k < return.at ==> (a[k] != 0 && a[k] == b[k])))
  _ensures(return.at == cap ==> return.order == 0)
  _ensures(return.at < cap ==> (a[return.at] == 0 || a[return.at] != b[return.at]))
  _ensures(return.at < cap ==> return.order == (a[return.at] < b[return.at] ? -1 : (a[return.at] > b[return.at] ? 1 : 0)))
{
  size_t i = 0U;
  while (i < cap && a[i] != 0U && a[i] == b[i])
    _invariant(i <= cap && cap <= a._length && cap <= b._length)
    _invariant(_forall(size_t k, k < i ==> (a[k] != 0 && a[k] == b[k])))
    _decreases(cap - i)
  {
    i++;
  }
  femu_authcfg_ac_label_order_t result = {i, 0};
  if (i != cap) {
    if (a[i] < b[i]) result.order = -1;
    else if (a[i] > b[i]) result.order = 1;
  }
  return result;
}

/* Counters sort by service label, app, optional function, category and outcome, in that priority order. */
static inline int32_t femu_authcfg_ac_counter_order(uint8_t service_a, uint8_t service_b, int32_t app,
                                                    bool has_a, bool has_b, int32_t name,
                                                    uint8_t category_a, uint8_t category_b, bool admit_a, bool admit_b)
  _ensures(service_a != service_b ==> return == (service_a < service_b ? -1 : 1))
  _ensures((service_a == service_b && app != 0) ==> return == app)
  _ensures((service_a == service_b && app == 0 && has_a != has_b) ==> return == (has_a ? 1 : -1))
  _ensures((service_a == service_b && app == 0 && has_a == has_b && name != 0) ==> return == name)
  _ensures((service_a == service_b && app == 0 && has_a == has_b && name == 0 && category_a != category_b) ==>
            return == (category_a < category_b ? -1 : 1))
  _ensures((service_a == service_b && app == 0 && has_a == has_b && name == 0 && category_a == category_b) ==>
            return == (admit_a == admit_b ? 0 : (admit_a ? 1 : -1)))
{
  if (service_a != service_b) return service_a < service_b ? -1 : 1;
  if (app != 0) return app;
  if (has_a != has_b) return has_a ? 1 : -1;
  if (name != 0) return name;
  if (category_a != category_b) return category_a < category_b ? -1 : 1;
  if (admit_a != admit_b) return admit_a ? 1 : -1;
  return 0;
}

#endif
