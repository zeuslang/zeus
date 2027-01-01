#include <stdint.h>

extern int printf(const char *fmt, ...);

static uint8_t g_flags[200001];

static uint32_t sieve_and_crc(int limit) {
    for (int i = 0; i <= limit; i++) {
        g_flags[i] = 1;
    }
    g_flags[0] = 0;
    g_flags[1] = 0;
    for (int p = 2; p * p <= limit; p++) {
        if (g_flags[p]) {
            for (int m = p * p; m <= limit; m += p) {
                g_flags[m] = 0;
            }
        }
    }

    uint32_t crc = 0xffffffffu;
    int primes = 0;
    for (int i = 2; i <= limit; i++) {
        if (g_flags[i]) {
            primes++;
            crc ^= (uint32_t)i;
            for (int b = 0; b < 8; b++) {
                if (crc & 1u) {
                    crc = (crc >> 1) ^ 0xedb88320u;
                } else {
                    crc >>= 1;
                }
            }
        }
    }
    return crc ^ (uint32_t)primes;
}

int main(void) {
    uint32_t acc = 0u;
    for (int round = 0; round < 40; round++) {
        acc ^= sieve_and_crc(200000);
    }
    uint32_t single = sieve_and_crc(200000);
    printf("sieve_crc=0x%08x acc=0x%08x\n", single, acc);
    return 0;
}
