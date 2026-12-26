#ifndef FEMU_PRODUCT_PORT_BROWSER_H
#define FEMU_PRODUCT_PORT_BROWSER_H
#include <stdbool.h>
#include "pal.h"

static inline bool femu_pp_browser_refused(bool origin, bool cross_site, bool trusted, bool navigation)
  _ensures(return == (!origin && cross_site && !trusted && !navigation))
{
  return !origin && cross_site && !trusted && !navigation;
}

#endif
