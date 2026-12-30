// PE32 fixture: handles breakpoint exceptions inside and after the range. wine
// needs its SIGTRAP handler for that.
#include <windows.h>

static volatile int hits;
static LONG CALLBACK handler(EXCEPTION_POINTERS *e)
{
    if (e->ExceptionRecord->ExceptionCode != EXCEPTION_BREAKPOINT)
        return EXCEPTION_CONTINUE_SEARCH;
    hits++;
    e->ContextRecord->Eip++;
    return EXCEPTION_CONTINUE_EXECUTION;
}
__declspec(noinline) void traced(void) { __asm__("int3"); __asm__("int3"); }
__declspec(noinline) void finish(void) { __asm__(""); }

int main(void)
{
    AddVectoredExceptionHandler(1, handler);
    traced();
    finish();
    __asm__("int3");
    return hits != 3;
}
