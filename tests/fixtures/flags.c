// Native fixture: ways for the tracer's trap flag to leak into the target.
// Any leak kills this program or its child with SIGTRAP.
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

static volatile int handled;
static void on_info(int s, siginfo_t *i, void *c) { handled += 1; }
static void on_plain(int s) { handled += 10; }

__attribute__((noinline)) int traced(void)
{
    __asm__ volatile("pushf; popf" ::: "memory", "cc");
    raise(SIGUSR1);
    raise(SIGUSR2);
    pid_t child = fork();
    if (child == 0)
        _exit(7);
    int status;
    waitpid(child, &status, 0);
    return status;
}

__attribute__((noinline)) void after(void) { __asm__(""); }

int main(void)
{
    struct sigaction a = {.sa_sigaction = on_info, .sa_flags = SA_SIGINFO};
    sigaction(SIGUSR1, &a, 0);
    signal(SIGUSR2, on_plain);
    int status = traced();
    after();
    int ok = handled == 11 && WIFEXITED(status) && WEXITSTATUS(status) == 7;
    printf("handled=%d status=%x\n", handled, status);
    return !ok;
}
