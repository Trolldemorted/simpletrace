// Fixture: signals and threads before, inside and after the range, and signals in
// another thread all the time; without the latter if there is an argument.
#include <pthread.h>
#include <signal.h>

static volatile int stop, seen;
static void handler(int s) { seen++; }
static void *nothing(void *unused) { return 0; }
static void *noisy(void *unused)
{
    while (!stop)
        pthread_kill(pthread_self(), SIGUSR2);
    return 0;
}
static void noise(int n)
{
    pthread_t t;
    for (int i = 0; i < n; i++) {
        raise(SIGUSR1);
        pthread_create(&t, 0, nothing, 0);
        pthread_join(t, 0);
    }
}
__attribute__((noinline)) void traced(void) { noise(3); }
__attribute__((noinline)) void after(void) { __asm__(""); }

int main(int argc, char **argv)
{
    pthread_t t;
    stop = argc > 1;
    signal(SIGUSR1, handler);
    signal(SIGUSR2, handler);
    pthread_create(&t, 0, noisy, 0);
    noise(50);
    traced();
    after();
    noise(50);
    stop = 1;
    pthread_join(t, 0);
    return 0;
}
