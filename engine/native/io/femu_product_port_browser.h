#ifndef FEMU_PRODUCT_PORT_BROWSER_H
#define FEMU_PRODUCT_PORT_BROWSER_H
#include <stdbool.h>
#include "pal.h"

static inline bool femu_pp_browser_refused(bool origin, bool cross_site, bool trusted, bool get, bool unique,
                                           bool document_route, bool navigate, bool document,
                                           bool object, bool no_cors, bool media)
  _ensures(return == (!origin && cross_site && !trusted && !(get && unique &&
             ((document_route && navigate && document) || (object && no_cors && media)))))
{
  return !origin && cross_site && !trusted && !(get && unique &&
             ((document_route && navigate && document) || (object && no_cors && media)));
}

#endif
