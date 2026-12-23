#ifndef FEMU_GFE_PAGE_H
#define FEMU_GFE_PAGE_H

/* The HTML answers of the front end before production's REST services, for requests that reach no service: a request
 * target over its limit, and a method and path that name no RPC. The strict profile sends them. */
#define FEMU_GFE_HTML_TYPE "text/html; charset=UTF-8"
#define FEMU_GFE_BAD_REQUEST_HTML \
  "<!DOCTYPE html><html lang=en><title>Error 400 (Bad Request)</title><p>Bad Request</p></html>"
#define FEMU_GFE_NOT_FOUND_HTML \
  "<!DOCTYPE html><html lang=en><title>Error 404 (Not Found)</title><p>Not Found</p></html>"

/* The longest request target the front end passes to a service. */
#define FEMU_GFE_MAX_TARGET_BYTES 16384U

#endif
