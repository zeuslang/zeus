#ifndef ZEUS_WASI_STDIO_H
#define ZEUS_WASI_STDIO_H

#include <stddef.h>
#include <stdarg.h>

typedef struct ZEUS_WASI_FILE {
    int fd;
    int err;
    int eof;
} FILE;

extern FILE *stdin;
extern FILE *stdout;
extern FILE *stderr;

#ifndef EOF
#define EOF (-1)
#endif
#ifndef SEEK_SET
#define SEEK_SET 0
#define SEEK_CUR 1
#define SEEK_END 2
#endif
#ifndef BUFSIZ
#define BUFSIZ 1024
#endif
#ifndef L_tmpnam
#define L_tmpnam 32
#endif
#ifndef _IOFBF
#define _IOFBF 0
#define _IOLBF 1
#define _IONBF 2
#endif

int printf(const char *fmt, ...);
int fprintf(FILE *fp, const char *fmt, ...);
int sprintf(char *buf, const char *fmt, ...);
int snprintf(char *buf, size_t cap, const char *fmt, ...);
int vprintf(const char *fmt, va_list ap);
int vfprintf(FILE *fp, const char *fmt, va_list ap);
int vsprintf(char *buf, const char *fmt, va_list ap);
int vsnprintf(char *buf, size_t cap, const char *fmt, va_list ap);
int sscanf(const char *str, const char *fmt, ...);

int putchar(int c);
int puts(const char *s);
int fputc(int c, FILE *fp);
int putc(int c, FILE *fp);
int fgetc(FILE *fp);
int getc(FILE *fp);
int getchar(void);
int ungetc(int c, FILE *fp);
char *fgets(char *s, int n, FILE *fp);
int fputs(const char *s, FILE *fp);
size_t fwrite(const void *ptr, size_t size, size_t nmemb, FILE *fp);
size_t fread(void *ptr, size_t size, size_t nmemb, FILE *fp);
int fflush(FILE *fp);
int ferror(FILE *fp);
int feof(FILE *fp);
void clearerr(FILE *fp);
FILE *fopen(const char *path, const char *mode);
FILE *freopen(const char *path, const char *mode, FILE *fp);
FILE *tmpfile(void);
char *tmpnam(char *s);
int setvbuf(FILE *fp, char *buf, int mode, size_t size);
int fclose(FILE *fp);
int fseek(FILE *fp, long off, int whence);
long ftell(FILE *fp);
void rewind(FILE *fp);
int remove(const char *path);
int rename(const char *oldpath, const char *newpath);
void perror(const char *s);

#endif
