#ifndef FEMU_CONFIG_PORT_SOURCE_H
#define FEMU_CONFIG_PORT_SOURCE_H

#include <stdbool.h>
#include <stdint.h>
#include "pal.h"

#define FEMU_STORAGE_DEFAULT_PORT 9199U
#define FEMU_PORT_DEFAULT 1U
#define FEMU_PORT_CANONICAL 2U
#define FEMU_PORT_FIREBASE 3U
#define FEMU_PORT_SHADOWED 4U

/* A port of zero is explicit. Only the presence of a port selects its source. */
static inline uint32_t femu_config_port_source(bool canonical, bool firebase)
  _ensures(return <= 4)
  _ensures((return == 1) == (!canonical && !firebase))
  _ensures((return == 2) == (canonical && !firebase))
  _ensures((return == 3) == (!canonical && firebase))
  _ensures((return == 4) == (canonical && firebase))
{
  if (firebase) return canonical ? FEMU_PORT_SHADOWED : FEMU_PORT_FIREBASE;
  if (canonical) return FEMU_PORT_CANONICAL;
  return FEMU_PORT_DEFAULT;
}

static inline uint16_t femu_config_overlay_port(uint16_t current, bool present, uint16_t replacement)
  _ensures(return == (present ? replacement : current))
{
  return present ? replacement : current;
}

/* Resolve the configured listener before --only decides whether to bind it. */
static inline uint16_t femu_storage_configured_port(bool canonical, uint16_t port, bool overlay, uint16_t replacement,
                                                   bool flag, uint16_t requested)
  _ensures(return == (flag ? requested : (overlay ? replacement : (canonical ? port : 9199U))))
{
  if (flag) return requested;
  if (overlay) return replacement;
  if (canonical) return port;
  return FEMU_STORAGE_DEFAULT_PORT;
}

/* The control endpoint is mandatory. An excluded Auth listener cannot reserve its configured port. */
static inline uint16_t femu_selected_port(bool excluded, uint16_t port)
  _ensures(return == (excluded ? 0 : port))
{
  return excluded ? 0U : port;
}

#endif
