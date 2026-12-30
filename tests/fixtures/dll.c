#include <windows.h>

static volatile int state;
__declspec(noinline) void dll_init(void) { state = 40; }
__declspec(dllexport) int dll_add(int a, int b) { return a + b + state; }

BOOL WINAPI DllMain(HINSTANCE instance, DWORD reason, LPVOID reserved)
{
    if (reason == DLL_PROCESS_ATTACH)
        dll_init();
    return TRUE;
}
