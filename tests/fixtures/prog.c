// Native fixture: direct, indirect and libc calls. argv[1] diverges at run time.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

__attribute__((noinline)) int leaf(int x) { __asm__(""); return x + 1; }
__attribute__((noinline)) int other(int x) { __asm__(""); return x + 2; }
int (*volatile fp)(int) = leaf;

__attribute__((noinline)) int traced(int n)
{
    int sum = leaf(n);
    for (int i = 0; i < n; i++)
        sum += fp(i);
    free(malloc(100));
    return sum;
}

int main(int argc, char **argv)
{
    if (argc > 1 && !strcmp(argv[1], "diverge"))
        fp = other;
    int a = traced(3);
    int b = traced(5);
    printf("%d %d\n", a, b);
    return 0;
}
