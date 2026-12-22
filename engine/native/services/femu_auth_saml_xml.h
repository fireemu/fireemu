#ifndef FEMU_AUTH_SAML_XML_H
#define FEMU_AUTH_SAML_XML_H
#include <stdbool.h>
typedef struct sx sx;
sx *sx_parse(char *xml);
void sx_free(sx *root);
sx *sx_child(sx *parent, const char *ns, const char *local);
sx *sx_next(sx *node, const char *ns, const char *local);
const char *sx_attr(sx *node, const char *name);
const char *sx_text(sx *node);
bool sx_is(sx *node, const char *ns, const char *local);
bool sx_contains(sx *node, const char *ns, const char *local);
char *sx_c14n(sx *node, sx *omit, const char *prefix_list, bool comments);
#endif
