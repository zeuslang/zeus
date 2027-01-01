/* EXPECT: [SC0031] */
int bad_static_oob(const int buf[static 4]) __bounds_proven {
    return buf[4];
}
