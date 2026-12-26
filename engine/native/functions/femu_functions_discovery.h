#ifndef FEMU_FUNCTIONS_DISCOVERY_H
#define FEMU_FUNCTIONS_DISCOVERY_H
#include <limits.h>
#include <stdbool.h>
#include <stddef.h>

bool femu_functions_runtime_supported(const char *runtime);
bool femu_functions_python(const char *source, const char *runtime);
bool femu_find_python_runner(char path[PATH_MAX], char *error, size_t cap);

typedef struct {
  char path[PATH_MAX], beside[2][PATH_MAX];
  const char *source;
  bool native, workspace;
} femu_runner_location_t;

typedef struct {
  char path[PATH_MAX], version[258], errors[19][256];
  const char *source;
  unsigned failures;
} femu_node_location_t;

void femu_find_runner(femu_runner_location_t *runner, bool supervised);
bool femu_find_node(femu_node_location_t *node);
bool femu_find_worker_node(femu_node_location_t *node);
/* The Node a worker is started with: the first that is Node itself, which is not run here, or a shim that tells a
 * version. `femu_find_worker_node` checks it fully when the worker ends before its hello. */
bool femu_first_worker_node(char path[PATH_MAX]);
bool femu_resolve_custom_runner(const char *program, const char *functions_dir, char path[PATH_MAX]);
#endif
