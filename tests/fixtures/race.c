// Native fixture: eight threads keep running into both ranges at once, handle
// breakpoints of their own, and come and go. argv[1] = "exec": afterwards, a
// thread other than the first replaces the program.
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static volatile int trapped;
static char **args;
static void on_trap(int s) { __atomic_add_fetch(&trapped, 1, __ATOMIC_RELAXED); }

__attribute__((noinline)) int leaf(int x) { __asm__(""); return x + 1; }
__attribute__((noinline)) int first(int n) { return leaf(n) + 1; }
__attribute__((noinline)) int second(int n) { return leaf(leaf(n)) + 1; }
__attribute__((noinline)) void after(void) { __asm__(""); }

static void *nothing(void *arg) { return 0; }
static void *worker(void *arg)
{
    for (int i = 0; i < 200; i++) {
        first(i);
        after();
        second(i);
        after();
        __asm__("int3");
        if (i % 50 == 0) {
            pthread_t t;
            pthread_create(&t, 0, nothing, 0);
            pthread_join(t, 0);
        }
    }
    return 0;
}
static void *replace(void *arg) { execl("/proc/self/exe", args[0], "again", (char *)0); return 0; }

int main(int argc, char **argv)
{
    pthread_t t[8];
    args = argv;
    signal(SIGTRAP, on_trap);
    for (int i = 0; i < 8; i++)
        pthread_create(&t[i], 0, worker, 0);
    for (int i = 0; i < 8; i++)
        pthread_join(t[i], 0);
    if (argc > 1 && !strcmp(argv[1], "exec")) {
        pthread_create(&t[0], 0, replace, 0);
        pthread_join(t[0], 0);
    }
    printf("trapped=%d\n", trapped);
    return trapped != 1600;
}
