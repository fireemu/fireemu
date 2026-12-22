#include <assert.h>
#include <stdint.h>
#include "femu_fs_managed_export.h"

void proof_fs_managed_export(void) {
  /* Masked CRC round-trip consistency */
  uint32_t m0 = femu_leveldb_mask_crc(0U);
  assert(m0 == FEMU_LEVELDB_MASK_DELTA);

  /* Collection filter limit */
  assert(femu_fs_managed_collection_limit_ok(0U));
  assert(femu_fs_managed_collection_limit_ok(100U));
  assert(!femu_fs_managed_collection_limit_ok(101U));

  /* GCS URI parsing */
  size_t bo = 0U, bl = 0U, po = 0U, pl = 0U;
  assert(femu_fs_managed_parse_gcs((const uint8_t *)"gs://my-bucket", 14U, &bo, &bl, &po, &pl));
  assert(bo == 5U && bl == 9U && pl == 0U);
  assert(femu_fs_managed_parse_gcs((const uint8_t *)"gs://my-bucket/a/b///", 21U, &bo, &bl, &po, &pl));
  assert(bo == 5U && bl == 9U && po == 15U && pl == 3U);
  assert(!femu_fs_managed_parse_gcs((const uint8_t *)"gs://", 5U, &bo, &bl, &po, &pl));
  assert(!femu_fs_managed_parse_gcs((const uint8_t *)"gs:///prefix", 12U, &bo, &bl, &po, &pl));
  assert(!femu_fs_managed_parse_gcs((const uint8_t *)"http://bucket/p", 15U, &bo, &bl, &po, &pl));

  /* Local output name security validation */
  assert(femu_fs_managed_output_name_local((const uint8_t *)"output-0", 8U));
  assert(!femu_fs_managed_output_name_local((const uint8_t *)"", 0U));
  assert(!femu_fs_managed_output_name_local((const uint8_t *)".", 1U));
  assert(!femu_fs_managed_output_name_local((const uint8_t *)"..", 2U));
  assert(!femu_fs_managed_output_name_local((const uint8_t *)"a/b", 3U));
  assert(!femu_fs_managed_output_name_local((const uint8_t *)"a\\b", 3U));
  assert(!femu_fs_managed_output_name_local((const uint8_t *)"a\x01", 2U));
}
