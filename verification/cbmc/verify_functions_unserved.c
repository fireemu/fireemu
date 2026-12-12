#include <assert.h>
#include "../../native/functions/femu_functions_pal.h"

void proof_functions_unserved(bool report, bool unsupported) {
  bool refused = femu_fn_unserved_refused(report, unsupported);
  assert(refused == (report ? false : !unsupported));
}
