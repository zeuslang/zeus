/* EXPECT: [SC0034] */
void bad(char *__null_terminated s) {
    s[0] = 'X'; /* mutating through __null_terminated pointer could overwrite '\0'! */
}
