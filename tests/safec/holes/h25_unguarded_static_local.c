/* EXPECT: [SC0024] */
int bad(void) {
    static int counter = 0; /* unguarded mutable static local! */
    counter++;
    return counter;
}
