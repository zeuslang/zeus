/* EXPECT: [SC0054] */
int main(int argc) _Pre(argc > 0) {
    return argc;
}
