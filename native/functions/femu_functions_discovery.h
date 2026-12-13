#ifndef FEMU_FUNCTIONS_DISCOVERY_H
#define FEMU_FUNCTIONS_DISCOVERY_H
#include <limits.h>
#include <stdbool.h>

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

void femu_find_runner(femu_runner_location_t *runner);
bool femu_find_node(femu_node_location_t *node);
bool femu_find_worker_node(femu_node_location_t *node);
bool femu_resolve_custom_runner(const char *program, const char *functions_dir, char path[PATH_MAX]);
#endif
