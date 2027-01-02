// Windows fixture: a thread is inside of an exception handler while the main thread runs
// through first(). Then it returns from there, with the registers of before, and runs
// through first() and second() itself. Writes the file argv[1] if it survives that.
// argv[2]: "wait" for 3 seconds in between, or "crash".
#include <stdio.h>
#include <string.h>
#include <windows.h>

static HANDLE inside, go;
__declspec(noinline) void first(void) { __asm__(""); }
__declspec(noinline) void first_end(void) { __asm__(""); }
__declspec(noinline) void leaf(void) { __asm__(""); }
__declspec(noinline) void second(void) { leaf(); }
__declspec(noinline) void second_end(void) { __asm__(""); }

static LONG CALLBACK handler(EXCEPTION_POINTERS *e)
{
    if (e->ExceptionRecord->ExceptionCode != EXCEPTION_ACCESS_VIOLATION)
        return EXCEPTION_CONTINUE_SEARCH;
    SetEvent(inside);
    WaitForSingleObject(go, INFINITE);
#ifdef _WIN64
    e->ContextRecord->Rip += 2;
#else
    e->ContextRecord->Eip += 2;
#endif
    return EXCEPTION_CONTINUE_EXECUTION;
}
static DWORD WINAPI worker(void *x)
{
#ifdef _WIN64
    __asm__ volatile("movb (%%rax), %%al" ::"a"(0));
#else
    __asm__ volatile("movb (%%eax), %%al" ::"a"(0));
#endif
    first();
    second();
    second_end();
    return 7;
}
int main(int argc, char **argv)
{
    DWORD code;
    inside = CreateEventA(0, 0, 0, 0);
    go = CreateEventA(0, 0, 0, 0);
    AddVectoredExceptionHandler(1, handler);
    HANDLE t = CreateThread(0, 0, worker, 0, 0, 0);
    WaitForSingleObject(inside, INFINITE);
    first();
    first_end();
    if (argc > 2 && !strcmp(argv[2], "crash"))
        RaiseException(0xE0000002, 0, 0, 0);
    Sleep(argc > 2 ? 3000 : 0);
    SetEvent(go);
    WaitForSingleObject(t, INFINITE);
    GetExitCodeThread(t, &code);
    if (code != 7)
        return 1;
    FILE *f = fopen(argv[1], "w");
    fputs("ok", f);
    fclose(f);
    return 0;
}
