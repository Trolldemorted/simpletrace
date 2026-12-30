// Native fixture: signal state that tracing must not disturb.
// Exits with 0 only if every handler ran and every mask reads back unchanged.
#include <signal.h>
#include <stdio.h>
#include <sys/syscall.h>
#include <unistd.h>

static volatile int trapped, stopped, leaves, bad;
static void on_trap(int s)
{
    sigset_t now;
    sigprocmask(SIG_BLOCK, 0, &now);
    bad |= !sigismember(&now, SIGTRAP);
    trapped++;
}
static void on_stop(int s) { stopped++; }
static void on_usr1(int s) {}

__attribute__((noinline)) void leaf(void) { leaves++; __asm__(""); }

// A signal is delivered right before a call executes.
__attribute__((noinline)) void signal_before_call(long pid)
{
    __asm__ volatile(
#ifdef __x86_64__
        "syscall; call leaf" :: "a"(SYS_kill), "D"(pid), "S"(SIGUSR1) : "rcx", "rdx", "r11", "memory");
#else
        "int $0x80; call leaf" :: "a"(SYS_kill), "b"(pid), "c"(SIGUSR1) : "edx", "memory");
#endif
}

__attribute__((noinline)) void traced(void)
{
    sigset_t trap, old;
    __asm__("int3");
    raise(SIGTRAP);
    __asm__("int3");
    raise(SIGTSTP);
    raise(SIGTTIN);
    signal_before_call(getpid());

    // Blocked across a handler and across the end of the range.
    sigemptyset(&trap);
    sigaddset(&trap, SIGTRAP);
    sigprocmask(SIG_BLOCK, &trap, &old);
    bad |= sigismember(&old, SIGTRAP);
    raise(SIGUSR1);
    sigprocmask(SIG_BLOCK, 0, &old);
    bad |= !sigismember(&old, SIGTRAP);
}

__attribute__((noinline)) void after(void) { __asm__(""); }

int main(void)
{
    sigset_t now;
    signal(SIGTRAP, on_trap);
    signal(SIGTSTP, on_stop);
    signal(SIGTTIN, on_stop);
    signal(SIGUSR1, on_usr1);
    traced();
    after();
    sigprocmask(SIG_BLOCK, 0, &now);
    bad |= !sigismember(&now, SIGTRAP);
    sigemptyset(&now);
    sigprocmask(SIG_SETMASK, &now, 0);
    __asm__("int3");
    printf("trapped=%d stopped=%d leaves=%d bad=%d\n", trapped, stopped, leaves, bad);
    return !(trapped == 4 && stopped == 2 && leaves == 1 && !bad);
}
