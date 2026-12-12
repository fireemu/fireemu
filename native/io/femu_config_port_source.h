#ifndef FEMU_CONFIG_PORT_SOURCE_H
#define FEMU_CONFIG_PORT_SOURCE_H

#include <stdbool.h>
#include <stdint.h>
#include "pal.h"

#define FEMU_PORT_SHARED 0U
#define FEMU_PORT_DEFAULT 1U
#define FEMU_PORT_CANONICAL 2U
#define FEMU_PORT_FIREBASE 3U
#define FEMU_PORT_SHADOWED 4U

/* A port of zero is explicit. Only the presence of a port selects its source. */
static inline uint32_t femu_config_port_source(bool storage, bool canonical, bool firebase)
  _ensures(return <= 4)
  _ensures((return == 0) == (storage && !canonical && !firebase))
  _ensures((return == 1) == (!storage && !canonical && !firebase))
  _ensures((return == 2) == (canonical && !firebase))
  _ensures((return == 3) == (!canonical && firebase))
  _ensures((return == 4) == (canonical && firebase))
{
  if (firebase) return canonical ? FEMU_PORT_SHADOWED : FEMU_PORT_FIREBASE;
  if (canonical) return FEMU_PORT_CANONICAL;
  return storage ? FEMU_PORT_SHARED : FEMU_PORT_DEFAULT;
}

#endif
