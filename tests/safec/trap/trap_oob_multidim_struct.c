typedef struct {
    int m[6][3];
} Grid;

int main(void) {
    Grid g = {0};
    volatile int i = 6;
    g.m[i][0] = 9;
    return g.m[0][0];
}
