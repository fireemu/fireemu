#ifndef FEMU_FUNCTIONS_PYTHON_H
#define FEMU_FUNCTIONS_PYTHON_H

#include <limits.h>
#include <stdbool.h>
#include <stddef.h>

typedef struct {
  char venv[PATH_MAX], interpreter[PATH_MAX];
  char version[128], sdk[128], admin[128];
} femu_python_env_t;

bool femu_python_preflight(const char *source, const char *runtime, femu_python_env_t *env, char *error, size_t cap);
void femu_python_argv(femu_python_env_t *env, char *script, char *source, char *argv[7]);

#endif
