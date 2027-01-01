#ifndef ZEUS_DAP_SERVER_H
#define ZEUS_DAP_SERVER_H

/* Entry point for `zeus dap` (CLI-only; zero ptrace; never linked into libzeus_interp.a) */
int zeus_dap_main(int argc, char **argv);

#endif /* ZEUS_DAP_SERVER_H */
