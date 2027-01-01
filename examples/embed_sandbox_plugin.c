/*
 * examples/embed_sandbox_plugin.c — Production-Grade Sandboxed Safe C Plugin Host
 *
 * Models a Vybe-style host app embedding libzeus_interp.a (zero JIT, zero MAP_JIT,
 * zero host filesystem includes) for:
 *   - Permission policy hooks (zero-marshalling const struct pointer)
 *   - Custom /command handlers writing replies via validated host callbacks
 *   - In-memory virtual headers (<plugin_api.h>) + embedded freestanding headers
 *   - Lightweight 64 KiB stack / 4096 regs / 64 call-depth / per-call step gas
 *
 * Build against the interpreter-only SDK:
 *   cc -std=c11 -O2 -Ibuild/sdk/include build/sdk/examples/embed_sandbox_plugin.c \
 *      build/sdk/lib/libzeus_interp.a -lm -o embed_sandbox_plugin
 */
#include "zeus.h"

#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef struct PermReq {
    const char *tool;
    const char *command;
    int32_t risk;
} PermReq;

typedef struct HostState {
    char reply[256];
    int32_t reply_count;
} HostState;

static ZeusStatus host_str_eq(ZeusContext *ctx, void *ud,
                             const ZeusVal *args, size_t argc, ZeusVal *out_ret) {
    (void)ud;
    const char *a = NULL, *b = NULL;
    size_t al = 0u, bl = 0u;
    if (argc < 2u ||
        !zeus_interp_read_cstr(ctx, args[0].ptr, 1024u, &a, &al) ||
        !zeus_interp_read_cstr(ctx, args[1].ptr, 1024u, &b, &bl)) {
        *out_ret = zeus_val_i64(0);
        return ZEUS_OK;
    }
    *out_ret = zeus_val_i64((al == bl && memcmp(a, b, al) == 0) ? 1 : 0);
    return ZEUS_OK;
}

static ZeusStatus host_str_has(ZeusContext *ctx, void *ud,
                              const ZeusVal *args, size_t argc, ZeusVal *out_ret) {
    (void)ud;
    const char *hay = NULL, *ndl = NULL;
    size_t hl = 0u, nl = 0u;
    if (argc < 2u ||
        !zeus_interp_read_cstr(ctx, args[0].ptr, 4096u, &hay, &hl) ||
        !zeus_interp_read_cstr(ctx, args[1].ptr, 256u, &ndl, &nl)) {
        *out_ret = zeus_val_i64(0);
        return ZEUS_OK;
    }
    *out_ret = zeus_val_i64(strstr(hay, ndl) != NULL ? 1 : 0);
    return ZEUS_OK;
}

static ZeusStatus host_reply(ZeusContext *ctx, void *ud,
                            const ZeusVal *args, size_t argc, ZeusVal *out_ret) {
    HostState *hs = (HostState *)ud;
    const char *msg = NULL;
    size_t len = 0u;
    if (hs == NULL || argc < 1u ||
        !zeus_interp_read_cstr(ctx, args[0].ptr, sizeof(hs->reply) - 1u, &msg, &len)) {
        return ZEUS_ERR_TRAP;
    }
    memcpy(hs->reply, msg, len + 1u);
    hs->reply_count++;
    *out_ret = zeus_val_i64((int64_t)len);
    return ZEUS_OK;
}

int main(void) {
    const char *api_h =
        "#ifndef PLUGIN_API_H\n"
        "#define PLUGIN_API_H\n"
        "#include <stdint.h>\n"
        "#include <stddef.h>\n"
        "enum { POLICY_ASK = 0, POLICY_ALLOW = 1, POLICY_DENY = 2 };\n"
        "typedef struct PermReq {\n"
        "    const char *tool;\n"
        "    const char *command;\n"
        "    int32_t risk;\n"
        "} PermReq;\n"
        "extern int host_str_eq(const char *a, const char *b);\n"
        "extern int host_str_has(const char *hay, const char *ndl);\n"
        "extern int host_reply(const char *msg);\n"
        "#endif\n";

    const char *plugin_c =
        "#include <plugin_api.h>\n"
        "int on_permission(const PermReq *req) {\n"
        "    if (host_str_eq(req->tool, \"Bash\")) {\n"
        "        if (host_str_has(req->command, \"rm -rf\")) {\n"
        "            (void)host_reply(\"blocked dangerous shell command\");\n"
        "            return POLICY_DENY;\n"
        "        }\n"
        "        if (req->risk <= 1) {\n"
        "            return POLICY_ALLOW;\n"
        "        }\n"
        "    }\n"
        "    return POLICY_ASK;\n"
        "}\n"
        "int on_command(const char *arg) {\n"
        "    if (host_str_eq(arg, \"ping\")) {\n"
        "        (void)host_reply(\"pong\");\n"
        "        return 0;\n"
        "    }\n"
        "    char msg[16] = { 'u', 'n', 'k', 'n', 'o', 'w', 'n', '\\0' };\n"
        "    (void)host_reply(msg);\n"
        "    return 1;\n"
        "}\n";

    ZeusContext *ctx = zeus_new();
    if (ctx == NULL) { return 1; }

    HostState hs;
    memset(&hs, 0, sizeof(hs));
    (void)zeus_set_opt_level(ctx, ZEUS_OPT_O2);
    zeus_set_sandbox(ctx, ZEUS_SANDBOX_STRICT);
    zeus_set_safe_c(ctx, ZEUS_SAFEC_ENABLE | ZEUS_SAFEC_FORBID_UNSAFE, ZEUS_SAFEC_BOUNDS_RUNTIME);
    zeus_interp_set_stack_limit(ctx, 64u * 1024u);
    zeus_interp_set_reg_limit(ctx, 4096u);
    zeus_interp_set_call_depth_limit(ctx, 64u);
    zeus_interp_set_step_limit(ctx, 50000u);

    if (zeus_add_virtual_header(ctx, "plugin_api.h", api_h, strlen(api_h)) != ZEUS_OK ||
        zeus_interp_add_host_fn(ctx, "host_str_eq", host_str_eq, &hs) != ZEUS_OK ||
        zeus_interp_add_host_fn(ctx, "host_str_has", host_str_has, &hs) != ZEUS_OK ||
        zeus_interp_add_host_fn(ctx, "host_reply", host_reply, &hs) != ZEUS_OK ||
        zeus_add_string(ctx, "policy_plugin.c", plugin_c, strlen(plugin_c)) != ZEUS_OK ||
        zeus_interp_finalize(ctx) != ZEUS_OK) {
        for (size_t i = 0u; i < zeus_diag_count(ctx); i++) {
            zeus_print_diag(ctx, zeus_diag_get(ctx, i), stderr);
        }
        zeus_free(ctx);
        return 1;
    }

    const char *t_bash = "Bash";
    const char *c_bad = "sudo rm -rf /tmp/x";
    const char *c_ok = "git status";
    const char *cmd_arg = "ping";
    PermReq r_bad = { t_bash, c_bad, 3 };
    PermReq r_ok = { t_bash, c_ok, 0 };

    (void)zeus_interp_allow_host_region(ctx, t_bash, strlen(t_bash) + 1u, false);
    (void)zeus_interp_allow_host_region(ctx, c_bad, strlen(c_bad) + 1u, false);
    (void)zeus_interp_allow_host_region(ctx, c_ok, strlen(c_ok) + 1u, false);
    (void)zeus_interp_allow_host_region(ctx, cmd_arg, strlen(cmd_arg) + 1u, false);
    (void)zeus_interp_allow_host_region(ctx, &r_bad, sizeof(r_bad), false);
    (void)zeus_interp_allow_host_region(ctx, &r_ok, sizeof(r_ok), false);

    ZeusInterpFn fn_perm = zeus_interp_get_fn(ctx, "on_permission");
    ZeusInterpFn fn_cmd = zeus_interp_get_fn(ctx, "on_command");
    ZeusVal a = zeus_val_ptr(&r_bad), rv = zeus_val_void();
    if (zeus_interp_call_fn(ctx, fn_perm, &a, 1u, &rv) != ZEUS_OK || rv.i64 != 2) {
        zeus_free(ctx);
        return 1;
    }
    printf("embed_sandbox_plugin: perm(bad)=%lld reply='%s'\n", (long long)rv.i64, hs.reply);

    zeus_interp_reset_steps(ctx);
    a = zeus_val_ptr(&r_ok);
    if (zeus_interp_call_fn(ctx, fn_perm, &a, 1u, &rv) != ZEUS_OK || rv.i64 != 1) {
        zeus_free(ctx);
        return 1;
    }

    zeus_interp_reset_steps(ctx);
    a = zeus_val_ptr((void *)(uintptr_t)cmd_arg);
    if (zeus_interp_call_fn(ctx, fn_cmd, &a, 1u, &rv) != ZEUS_OK || rv.i64 != 0 ||
        strcmp(hs.reply, "pong") != 0) {
        zeus_free(ctx);
        return 1;
    }
    printf("embed_sandbox_plugin: perm(ok)=1 cmd(ping)='%s' replies=%d\n", hs.reply, hs.reply_count);
    zeus_free(ctx);
    return 0;
}
