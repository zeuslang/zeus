#ifndef ZEUS_WASI_TIME_H
#define ZEUS_WASI_TIME_H

#include <stddef.h>

typedef long long time_t;
typedef long long clock_t;
#define CLOCKS_PER_SEC 1000000
#define TIME_UTC 1

struct timespec {
    time_t tv_sec;
    long tv_nsec;
};

struct tm {
    int tm_sec;
    int tm_min;
    int tm_hour;
    int tm_mday;
    int tm_mon;
    int tm_year;
    int tm_wday;
    int tm_yday;
    int tm_isdst;
};

time_t time(time_t *tloc);
int timespec_get(struct timespec *ts, int base);
clock_t clock(void);
double difftime(time_t t1, time_t t0);
struct tm *gmtime(const time_t *timer);
struct tm *localtime(const time_t *timer);
time_t mktime(struct tm *tm);
size_t strftime(char *s, size_t maxsize, const char *fmt, const struct tm *tm);

#endif
