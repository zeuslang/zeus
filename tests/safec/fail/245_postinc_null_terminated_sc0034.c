/* EXPECT: [SC0034] */
void bad(char *__null_terminated s) {
    (*s)++;
}
