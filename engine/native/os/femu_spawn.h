#ifndef FEMU_SPAWN_H
#define FEMU_SPAWN_H

#include <sys/types.h>

/* 両端ともexec時に閉じる。失敗時は呼び出し側の配列を変更しない。 */
int femu_spawn_pipe(int fds[2]);

/* 子は独立したプロセス群のリーダー。標準FDだけを渡し、負の値は/dev/nullに接続する。
 * 入力FDの所有権は移さない。失敗時は-1を返しerrnoを設定する。 */
pid_t femu_spawn(const char *program, char *const argv[], char *const env[], const char *cwd,
                 int input, int output, int diagnostic);

#endif
