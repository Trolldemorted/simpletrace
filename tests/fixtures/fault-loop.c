// Fixture, native and PE32: faults forever, because the handler returns without
// fixing anything. argv[1] = "finite": gives up after 500 faults, and faults at
// 20000 different addresses first. "raise" (native): sends itself the signal.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static volatile int faults, limit;
static char *volatile address;

#ifdef _WIN32
#include <windows.h>
static LONG CALLBACK handler(EXCEPTION_POINTERS *e)
{
    if (e->ExceptionRecord->ExceptionCode != EXCEPTION_ACCESS_VIOLATION)
        return EXCEPTION_CONTINUE_SEARCH;
    if (++faults == limit)
        ExitProcess(0);
    return EXCEPTION_CONTINUE_EXECUTION;
}
static void install(void) { AddVectoredExceptionHandler(1, handler); }
static void walk(void) {}
#else
#include <setjmp.h>
#include <signal.h>
#include <unistd.h>
static sigjmp_buf back;
static volatile int walking;
static void handler(int s)
{
    if (walking)
        siglongjmp(back, 1);
    if (++faults == limit)
        _exit(0);
}
static void install(void) { signal(SIGSEGV, handler); }
static void walk(void)
{
    walking = 1;
    for (volatile int i = 0; i < 20000; i++)
        if (!sigsetjmp(back, 1))
            *(volatile char *)(long)(i % 4096);
    walking = 0;
}
#endif

__attribute__((noinline)) void fault(void) { *(volatile char *)address; }

int main(int argc, char **argv)
{
    install();
    if (argc > 1 && !strcmp(argv[1], "finite")) {
        limit = 500;
        walk();
    }
#ifndef _WIN32
    while (argc > 1 && !strcmp(argv[1], "raise"))
        raise(SIGSEGV);
#endif
    fault();
    return 1;
}
