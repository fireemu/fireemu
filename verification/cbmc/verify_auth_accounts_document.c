#include <assert.h>
#include "../../native/services/femu_auth_accounts_document.h"

void proof_auth_accounts_document(bool object, bool present, bool array) {
  bool accepted = femu_auth_accounts_shape(object, present, array);
  assert(accepted == (object && !(present && !array)));
}
