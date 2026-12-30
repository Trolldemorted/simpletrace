// Fixture, native and PE32: goes on after the traced range, for --detach. All
// threads run into START all the time, and new threads (native: and processes)
// appear all the time. Ends after argv[1] seconds and then writes the file argv[2],
// unless anything went wrong. argv[3]: the main thread exits early.
#include <stdio.h>
#include <stdlib.h>

__attribute__((noinline)) void hot(void) { __asm__(""); }
__attribute__((noinline)) void cold(void) { __asm__(""); }
static volatile long rounds[4], children;
static volatile int stop;

static void work(int i)
{
    while (!stop) {
        hot();
        cold();
        rounds[i]++;
    }
}
static void finish(const char *path)
{
    for (int i = 0; i < 4; i++)
        if (!rounds[i])
            exit(2);
    FILE *f = fopen(path, "w");
    fprintf(f, "%ld", children);
    fclose(f);
    exit(0);
}

#ifdef _WIN32
#include <windows.h>
static DWORD WINAPI worker(void *i) { work((int)i); return 0; }
static DWORD WINAPI brief(void *i) { hot(); cold(); return 0; }
int main(int argc, char **argv)
{
    for (int i = 0; i < 4; i++)
        CreateThread(0, 0, worker, (void *)i, 0, 0);
    for (DWORD end = GetTickCount() + 1000 * atoi(argv[1]); GetTickCount() < end; children++) {
        HANDLE h = CreateThread(0, 0, brief, 0, 0, 0);
        if (!h || WaitForSingleObject(h, 10000))
            return 3;
        CloseHandle(h);
    }
    stop = 1;
    finish(argv[2]);
}
#else
#include <pthread.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
static char **args;
static void *worker(void *i) { work((long)i); return 0; }
static void *brief(void *i) { hot(); cold(); return 0; }
static void *churn(void *unused)
{
    for (time_t end = time(0) + atoi(args[1]); time(0) < end; children++) {
        pthread_t t;
        int status;
        if (pthread_create(&t, 0, brief, 0) || pthread_join(t, 0))
            exit(3);
        pid_t child = fork();
        if (!child) {
            hot();
            _exit(7);
        }
        // Reports children that were killed.
        if (waitpid(child, &status, 0) != child || !WIFEXITED(status) || WEXITSTATUS(status) != 7)
            exit(4);
    }
    stop = 1;
    finish(args[2]);
    return 0;
}
int main(int argc, char **argv)
{
    pthread_t t;
    args = argv;
    for (long i = 0; i < 4; i++)
        pthread_create(&t, 0, worker, (void *)i);
    pthread_create(&t, 0, churn, 0);
    if (argc > 3)
        pthread_exit(0);
    pthread_join(t, 0);
}
#endif
