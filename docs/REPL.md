# Zeus Interactive C11 & Safe C REPL (`zeus --repl` & `ZeusRepl`)

Zeus includes a zero-dependency ISO C11 interactive REPL available both as a terminal CLI (`zeus --repl`, or bare `zeus` on a TTY) and as an embeddable library API (`include/zeus_repl.h` inside both `libzeus.a` and iOS-safe `libzeus_interp.a`).

## Quick Start

```bash
# Launch interactive REPL (defaults to Safe C-ready bytecode interpreter at -O2)
zeus repl
# Or simply run `zeus` with no arguments on a TTY:
zeus

# Launch directly in Safe C mode or native W^X JIT mode
zeus repl -fsafe-c
zeus repl --jit -O2

# One-shot expression evaluation & piped non-TTY scripting
zeus repl -e 'int x = 21;' -e 'x * 2'
printf 'int sq(int n) { return n * n; }\nsq(12)\n' | zeus repl
```

## Key Features

- **Persistent Live Session State:** Declarations (`int x = 10;`, `double arr[4] = {1,2,3,4};`, `struct Vec2 p = {3,4};`) live in host-owned persistent slots whose bytes survive across mutations (`x += 5;`), function redefinitions (`int sq(int n) { ... }`), runtime initializers (`int y = sq(x);`), and live engine switches (`:mode interp` ↔ `:mode jit`).
- **Dual Execution Engines:**
  - `:mode interp` (default): Pure ISO C11 bytecode VM with step limits (`5,000,000` default), Safe C trap recovery, stdout capture, and `Ctrl+C` async interruption (`while(1){}` halts cleanly without losing session state).
  - `:mode jit`: Native W^X machine-code JIT compiling at `-O0`/`-O1`/`-O2`.
- **`ZeusType`-Driven Pretty Printing:** Prints scalars, `bool`, `char` (`'A' (65)`), `__int128`, escaped/colorized strings (pointer-validated in `interp` mode so forged pointers print `<invalid>` instead of crashing), arrays (truncated at 32 elements), structs/unions with `.field = value`, bitfields, and pointers.
- **Rolling Result History:** Every value-producing expression is stored into typed session variables `_`, `__`, `___`, and `_1`..`_100`.
- **Introspection:**
  - `<name>?` inspects variable type/size/address/value, function C signature, or `struct`/`union` field layout with byte offsets, `sizeof`, and `alignof`.
  - `<name>??` displays the exact syntax-highlighted source definition entered in the session.
- **Transactional Rollback & Undo:** Syntax errors, Safe C violations, and runtime traps never poison session state; diagnostics remap `<repl>:line:col` with colored caret underlines. `:undo` restores up to 32 previous states.
- **Zero-Dependency Raw-Mode Terminal UX:** Live syntax highlighting, matching-bracket highlight, Fish-style dim ghost autosuggestions, context-aware `<Tab>` completion (including struct `v.<Tab>` and pointer `p-><Tab>` fields, `#include <...`, and `:commands`), bracketed paste, multi-line auto-indent, Emacs kill-ring, `Ctrl+R` reverse search, persistent `~/.zeus_history` (or `$XDG_STATE_HOME/zeus/history`), auto-timer (`> 100 ms`), built-in 50-line pager, and startup `~/.zeusrc.c` (or `$XDG_CONFIG_HOME/zeus/init.c`).

## Magic Commands (`:` or `\`)

| Command | Description |
| --- | --- |
| `:help [safec\|modes\|shortcuts\|inspect]` | Categorized help or topic guide |
| `:mode [interp\|jit]` | Show or switch execution engine |
| `:safec [on\|off\|proven\|runtime]` | Toggle Safe C checking live |
| `:opt [0\|1\|2]` | Switch SSA optimization level (`-O0`/`-O1`/`-O2`) |
| `:asm <fn\|expr>` | Emit colorized ARM64/x86_64 disassembly |
| `:ir <fn\|expr>` | Dump SSA IR at current optimization level |
| `:ast <expr>` | Dump parsed AST and inferred C11 type |
| `:time <expr>` | Run once and show elapsed time + bytecode steps |
| `:bench <expr>` | Auto-calibrating microbenchmark (`interp` vs `jit` speedup) |
| `:vars`, `:funcs`, `:types` | List active session variables, functions, and types |
| `:err`, `:undo`, `:reset` | Show last error, undo last change, or reset session |
| `:load <file.c>`, `:save <file.c>` | Load a C file into session / export a standalone compilable `.c` |
| `:edit [file\|fn]`, `!<cmd>` | Edit in `$EDITOR` / run a host shell command |
| `:history [N]`, `:clearhistory`, `:clear` | Inspect/clear command history or clear screen |
| `:timer [auto\|on\|off]` | Configure elapsed-time display |
| `:q`, `:quit` | Exit REPL |

## Keyboard Shortcuts

- `Tab` — context-aware completion (`:commands`, `#include <...>`, session symbols, `v.` / `p->` fields)
- `Right` / `Ctrl+E` — accept full ghost history suggestion (`Alt+F` accepts next word)
- `Up` / `Down` (or `Alt+P` / `Alt+N`) — prefix-filtered history navigation
- `Ctrl+R` — interactive reverse incremental history search
- `Ctrl+A` / `Ctrl+E`, `Alt+B` / `Alt+F` — line/word navigation
- `Ctrl+K` / `Ctrl+U` / `Ctrl+W` / `Ctrl+Y` — kill to EOL / BOL / prev word / yank kill-ring
- `Ctrl+L` — clear screen & redraw
- `Ctrl+C` — cancel current line, interrupt running loop, or twice on empty line to quit
- `Ctrl+D` — quit on empty line

## Embedding `ZeusRepl` in Host Applications

`include/zeus_repl.h` exposes the headless, zero-global-state `ZeusRepl` engine in both `libzeus.a` (2.2 MiB, `interp` + `jit`) and `libzeus_interp.a` (1.3 MiB, 100% iOS / App Store safe with zero `MAP_JIT`, `PROT_EXEC`, `fork`, `system`, `popen`, or `termios` symbols):

```c
#include "zeus_repl.h"
#include <stdio.h>
#include <string.h>

int main(void) {
    ZeusReplConfig cfg = zeus_repl_config_default();
    cfg.safec_enabled = true;
    cfg.sandbox_flags = ZEUS_SANDBOX_STRICT;
    cfg.step_limit = 500000ULL;

    ZeusRepl *repl = zeus_repl_new(&cfg);
    ZeusReplResult res;
    if (zeus_repl_eval(repl, "int x = 21;", 11u, &res) == ZEUS_OK) {
        zeus_repl_result_free(&res);
    }
    if (zeus_repl_eval(repl, "x * 2", 5u, &res) == ZEUS_OK && res.has_value) {
        printf("result = %s (%s)\n", res.value_str, res.type_str);
    }
    zeus_repl_result_free(&res);
    zeus_repl_free(repl);
    return 0;
}
```

### Measured Interactive Turn Latency (Apple Silicon, Release `-O2`, 20 Session Declarations)

- **`interp` mode (`libzeus_interp.a`):** **~147 µs/turn** (`0.15 ms`, ~7x faster than the 1 ms interactive target)
- **`jit` mode (`libzeus.a`):** **~164 µs/turn** (`0.16 ms`)
