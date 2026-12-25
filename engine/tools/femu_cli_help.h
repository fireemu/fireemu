#pragma once

int femu_cli_supervised_up(int argc, char **argv);
int femu_cli_help(int argc, char **argv);
int femu_cli_usage(void);
/* Refuse a command that does not exist in one line, with the closest one that does. */
int femu_cli_unknown_command(const char *name);
