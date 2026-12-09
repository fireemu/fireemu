/* Cloud Storage object versioning (generations kept after an overwrite or a delete). Empty until that unit writes it; the Storage dispatch in `femu_storage.c` calls into it then. */

/* ISO C forbids an empty translation unit. */
typedef int femu_storage_versions_placeholder_t;
