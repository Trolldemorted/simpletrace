// Windows fixture, 32 and 64 bit: all the ways in which the kernel calls back into a
// program, and all that could make the tracer lose it. It counts the calls of mark()
// and writes their number to the file argv[1].
#include <stdio.h>
#include <windows.h>

static volatile int marks;
__declspec(noinline) void mark(void) { marks++; }

static LONG CALLBACK handler(EXCEPTION_POINTERS *e)
{
    DWORD code = e->ExceptionRecord->ExceptionCode;
    if (code != EXCEPTION_ACCESS_VIOLATION && code != 0xE0000001)
        return EXCEPTION_CONTINUE_SEARCH;
    mark();
    if (code == EXCEPTION_ACCESS_VIOLATION) // the two bytes of `mov (%eax), %al`
#ifdef _WIN64
        e->ContextRecord->Rip += 2;
#else
        e->ContextRecord->Eip += 2;
#endif
    return EXCEPTION_CONTINUE_EXECUTION;
}
static LRESULT CALLBACK window(HWND h, UINT m, WPARAM w, LPARAM l)
{
    mark();
    // A callback within a callback.
    if (m == WM_USER)
        SendMessageA(h, WM_USER + 1, 0, 0);
    // An exception within one.
    if (m == WM_USER + 1)
        RaiseException(0xE0000001, 0, 0, 0);
    return DefWindowProcA(h, m, w, l);
}
static void CALLBACK apc(ULONG_PTR x) { mark(); }
static DWORD WINAPI thread(void *x) { return 7; }

__declspec(noinline) void traced(void)
{
    DWORD code;
    MSG m;
    __asm__ volatile("pushf; popf" ::: "memory", "cc");
#ifdef _WIN64
    __asm__ volatile("movb (%%rax), %%al; call mark" ::"a"(0) : "rcx", "rdx", "r8", "r9", "r10", "r11", "memory", "cc");
#else
    __asm__ volatile("movb (%%eax), %%al; call _mark" ::"a"(0) : "ecx", "edx", "memory", "cc");
#endif
    OutputDebugStringA("fixture");
    mark();
    HWND h = CreateWindowExA(0, "t", "t", WS_OVERLAPPEDWINDOW, 0, 0, 90, 90, 0, 0, 0, 0);
    SendMessageA(h, WM_USER, 0, 0);
    PostMessageA(h, WM_USER, 0, 0);
    while (PeekMessageA(&m, 0, 0, 0, PM_REMOVE))
        DispatchMessageA(&m);
    DestroyWindow(h);
    QueueUserAPC(apc, GetCurrentThread(), 0);
    SleepEx(0, TRUE);
    HANDLE t = CreateThread(0, 0, thread, 0, 0, 0);
    WaitForSingleObject(t, INFINITE);
    GetExitCodeThread(t, &code);
    if (code == 7)
        mark();
}
__declspec(noinline) void after(void) { __asm__(""); }

int main(int argc, char **argv)
{
    WNDCLASSA c = {.lpfnWndProc = window, .lpszClassName = "t"};
    RegisterClassA(&c);
    AddVectoredExceptionHandler(1, handler);
    traced();
    after();
    FILE *f = fopen(argv[1], "w");
    fprintf(f, "%d", marks);
    fclose(f);
    return 0;
}
