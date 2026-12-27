#ifndef FEMU_APPCHECK_POOL_H
#define FEMU_APPCHECK_POOL_H

#include "femu_crypto.h"

/* 鍵を必要とするインスタンスごとに一度だけ呼ぶ。空なら呼び出し側で生成する。
 * 失敗・キャンセル時も、インスタンス破棄時にreleaseを一度呼ぶ。鍵は返却しない。 */
bool femu_appcheck_pool_acquire(femu_rsa2048_key_t *out, bool (*cancel)(const void *), const void *ctx);
void femu_appcheck_pool_release(void);

#ifdef FEMU_TEST_ALLOC_COUNTERS
unsigned femu_appcheck_pool_debug_ready(void);
unsigned femu_appcheck_pool_debug_hits(void);
#endif

#endif
