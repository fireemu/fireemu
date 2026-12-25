#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "femu_win32_poll_policy.h"

int main(void) {
  FILE *input = fopen("verification/pict/win32_poll.tsv", "r");
  char line[128], kind[16], interest[16], state[16];
  assert(input && fgets(line, sizeof line, input));
  unsigned rows = 0;
  while (fscanf(input, "%15s%15s%15s", kind, interest, state) == 3) {
    bool pipe = !strcmp(kind, "Pipe"), rd = !strcmp(interest, "Read"), wr = !strcmp(interest, "Write");
    bool data = !strcmp(state, "Data"), closed = !strcmp(state, "Closed");
    unsigned expected = 0;
    if (pipe && wr) expected = 2;
    if (pipe && rd && data) expected = 1;
    if (pipe && rd && closed) expected = 4;
    assert(femu_win_pipe_events(pipe, rd, wr, data, closed) == expected);
    ++rows;
  }
  assert(feof(input) && rows == 18);
  fclose(input);
}
