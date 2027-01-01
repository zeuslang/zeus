#include <stdio.h>
#include <stdint.h>
#include <string.h>

/* Regression test: ARM64 -O0 alias-resolved use_count propagation through
 * ptrtoint/inttoptr/zext when the aliased producer is an IR_CALL result. */
static const char *g_buf = NULL;
static size_t g_off = 0;

static const char *get_ptr_at_off(void) {
    return g_buf + g_off;
}

static uint32_t get_u32_val(uint32_t x) {
    return x * 3u + 7u;
}

static void check_pair(const void *expected, const void *actual) {
    printf("eq=%d diff=%td\n", expected == actual ? 1 : 0,
           (const char *)actual - (const char *)expected);
}

int main(void) {
    const char *s = "{ \"name\": ";
    g_buf = s;
    g_off = strlen(s);
    check_pair(s + strlen(s), get_ptr_at_off());
    printf("ptr_diff=%td\n", get_ptr_at_off() - s);
    uint64_t widened = (uint64_t)get_u32_val(11u) + (uint64_t)(uintptr_t)get_ptr_at_off() - (uint64_t)(uintptr_t)s;
    printf("widened=%llu\n", (unsigned long long)widened);
    return 0;
}
