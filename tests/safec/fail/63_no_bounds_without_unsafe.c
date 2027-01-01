/* EXPECT: [SC0106] */
_No_bounds_checks
int bad(int x) { return x + 1; }
