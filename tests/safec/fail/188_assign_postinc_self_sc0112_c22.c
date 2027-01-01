/* EXPECT: [SC0112] */
/* Campaign 22 soundness test (C19-1): `x = x++` has two unsequenced modifications
 * to `x` and MUST still fail [SC0112]. */
int bad_self_inc(int x) {
    x = x++;
    return x;
}
