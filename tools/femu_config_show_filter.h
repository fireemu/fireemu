#ifndef FEMU_CONFIG_SHOW_FILTER_H
#define FEMU_CONFIG_SHOW_FILTER_H
#include <stdbool.h>
#include "pal.h"

static inline bool femu_config_show_keep(bool explicit_only, bool explicit_origin, bool default_origin,
                                         bool ignored, bool has_value)
  _ensures(ignored ==> return == has_value)
  _ensures(!ignored && explicit_only ==> return == explicit_origin)
  _ensures(!ignored && !explicit_only ==> return == !default_origin)
{
  if (ignored) return has_value;
  if (explicit_only) return explicit_origin;
  return !default_origin;
}

static inline bool femu_config_show_origin(bool same_key, bool same_file, bool shadow)
  _ensures(return == (!same_key || !same_file || shadow))
{
  return shadow || !same_key || !same_file;
}

static inline bool femu_config_show_exact(bool written, bool production_exact, bool governed)
  _ensures(return == (!written && production_exact && governed))
{
  return production_exact && governed && !written;
}
#endif
