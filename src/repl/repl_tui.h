#ifndef ZEUS_REPL_TUI_H
#define ZEUS_REPL_TUI_H

#include <stdbool.h>

bool zeus_repl_stdin_is_tty(void);
int zeus_repl_tui_main(int argc, char **argv);

#endif /* ZEUS_REPL_TUI_H */
