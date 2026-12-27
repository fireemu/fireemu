#include "femu_ref.h"

/* Owned by Root: flipped to true before spawning the first world shard thread and reset to false
 * only after all shard threads have been joined. */
bool g_femu_mt_shared = false;
