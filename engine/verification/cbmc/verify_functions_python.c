#include <assert.h>
#include "../../native/functions/femu_functions_pal.h"

void proof_functions_python(bool declared, bool python, bool package, bool requirements) {
  bool selected = femu_fn_choose_python(declared, python, package, requirements);
  if (declared) assert(selected == python);
  else if (package) assert(!selected);
  else assert(selected == requirements);
}
