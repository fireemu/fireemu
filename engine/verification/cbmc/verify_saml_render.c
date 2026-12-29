#include <assert.h>
#include "../../native/services/femu_auth_saml_xml.c"

/* A comment is emitted only when requested and not explicitly omitted. */
void proof_saml_render(bool comments, bool omit) {
  char out[9] = {0};
  sx node = {.kind = COMMENT, .tag.value = "x"};
  writer w = {.b = {.s = out, .cap = sizeof out}, .omit = omit ? &node : NULL, .comments = comments};
  assert(render(&w, &node, NULL, 0U));
  assert(w.b.n == (comments && !omit ? 8U : 0U));
  assert(strcmp(out, comments && !omit ? "<!--x-->" : "") == 0);
}
