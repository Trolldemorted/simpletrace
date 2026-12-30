// Native fixture: calls one of two functions in anonymous memory. argv[1]
// selects the other one; nothing else differs.
#include <string.h>
#include <sys/mman.h>

typedef int (*function)(void);
__attribute__((noinline)) int traced(function f) { int r = f(); __asm__(""); return r; }
__attribute__((noinline)) void after(void) { __asm__(""); }

int main(int argc, char **argv)
{
    char *code = mmap((void *)0x7e0000000000, 4096, PROT_READ | PROT_WRITE | PROT_EXEC,
                      MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
    memcpy(code, "\xb8\1\0\0\0\xc3", 6);
    memcpy(code + 64, "\xb8\1\0\0\0\xc3", 6);
    int r = traced((function)(code + (argc > 1 ? 64 : 0)));
    after();
    return r - 1;
}
