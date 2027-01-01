#include <stdio.h>

static int g_order = 0;

__attribute__((constructor(101))) static void ctor_101(void) {
    printf("ctor101:%d\n", ++g_order);
}

__attribute__((constructor(250))) static void ctor_250(void) {
    printf("ctor250:%d\n", ++g_order);
}

__attribute__((constructor)) void ctor_default(void) {
    printf("ctordef:%d\n", ++g_order);
}

__attribute__((destructor(101))) static void dtor_101(void) {
    printf("dtor101:%d\n", ++g_order);
}

__attribute__((destructor(250))) static void dtor_250(void) {
    printf("dtor250:%d\n", ++g_order);
}

__attribute__((destructor)) void dtor_default(void) {
    printf("dtordef:%d\n", ++g_order);
}

int main(void) {
    printf("main:%d\n", ++g_order);
    return 0;
}
