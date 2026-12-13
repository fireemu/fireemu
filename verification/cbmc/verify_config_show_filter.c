#include <assert.h>
#include "../../tools/femu_config_show_filter.h"
void proof_config_show_filter(bool only, bool written, bool standard, bool unused, bool set) {
  assert(!femu_config_lint_refuse(only, written, standard, unused) ==
         ((!only || !written) && (!standard || !unused)));
  bool keep = femu_config_show_keep(only, written, standard, unused, set);
  assert(keep == ((unused && set) || (!unused && ((only && written) || (!only && !standard)))));
  assert(!femu_config_show_origin(only, written, standard) == (only && written && !standard));
  assert(!femu_config_show_exact(written, standard, set) == (written || !standard || !set));
}
