static int my_len(const char *s) {
    int n = 0;
    while (s[n] != '\0') { n++; }
    return n;
}
int main(void) {
    char buf[4] = {'a', 'b', 'c', 'd'};
    return my_len(buf);
}
