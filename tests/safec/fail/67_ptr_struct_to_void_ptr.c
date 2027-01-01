/* EXPECT: [SC0117] */
typedef struct HasPtr { int *p; } HasPtr;
void sink(void *v);
void bad(HasPtr *h) {
    sink((void *)h);
}
