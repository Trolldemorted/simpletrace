// Native fixture: only worker threads run the traced functions. Both workers
// exist before the first range starts, and wait in between.
// argv[1] = "exit": the worker ends inside of the range.
#include <dlfcn.h>
#include <pthread.h>
#include <semaphore.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static sem_t start[2], done;
static int quit;

__attribute__((noinline)) int leaf(int x) { __asm__(""); return x + 1; }
__attribute__((noinline)) int first(int n) { int s = leaf(n); if (quit) pthread_exit(0); return s + leaf(s); }
__attribute__((noinline)) void between(void) { __asm__(""); }
__attribute__((noinline)) int second(int n) { return leaf(n) + 1; }
__attribute__((noinline)) void after(void) { __asm__(""); }

static void *worker_a(void *arg)
{
    sem_wait(&start[0]);
    first(1);
    between();
    sem_post(&done);
    return 0;
}

static void *worker_b(void *arg)
{
    sem_wait(&start[1]);
    second(1);
    after();
    // Loads the module of the third range in a thread, too.
    void *lib = dlopen("./libplugin.so", RTLD_NOW);
    if (lib)
        ((void (*)(void))dlsym(lib, "plugin"))();
    sem_post(&done);
    return 0;
}

// Runs all the time without ever reaching an anchor.
static void *spinner(void *arg)
{
    for (volatile unsigned long i = 0;; i++)
        ;
}

int main(int argc, char **argv)
{
    pthread_t a, b, c;
    quit = argc > 1 && !strcmp(argv[1], "exit");
    sem_init(&start[0], 0, 0);
    sem_init(&start[1], 0, 0);
    sem_init(&done, 0, 0);
    pthread_create(&a, 0, worker_a, 0);
    pthread_create(&b, 0, worker_b, 0);
    pthread_create(&c, 0, spinner, 0);
    usleep(50000);
    sem_post(&start[0]);
    if (quit) {
        pthread_join(a, 0);
        return 0;
    }
    sem_wait(&done);
    sem_post(&start[1]);
    sem_wait(&done);
    puts("done");
    return 0;
}
