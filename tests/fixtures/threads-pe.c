// PE32 fixture: only worker threads run the traced functions, and one of them
// loads the DLL.
#include <windows.h>

static HANDLE go[2];
__declspec(noinline) int leaf(int x) { __asm__(""); return x + 1; }
__declspec(noinline) int first(int n) { return leaf(leaf(n)) + 1; }
__declspec(noinline) void between(void) { __asm__(""); }

static DWORD WINAPI worker_a(void *arg)
{
    WaitForSingleObject(go[0], INFINITE);
    first(1);
    between();
    return 0;
}
static DWORD WINAPI worker_b(void *arg)
{
    WaitForSingleObject(go[1], INFINITE);
    HMODULE dll = LoadLibraryA("fix.dll");
    return ((int (*)(int, int))(void *)GetProcAddress(dll, "dll_add"))(1, 1);
}

int main(void)
{
    HANDLE t[2];
    DWORD code;
    for (int i = 0; i < 2; i++)
        go[i] = CreateEventA(0, 0, 0, 0);
    t[0] = CreateThread(0, 0, worker_a, 0, 0, 0);
    t[1] = CreateThread(0, 0, worker_b, 0, 0, 0);
    Sleep(100);
    for (int i = 0; i < 2; i++) {
        SetEvent(go[i]);
        WaitForSingleObject(t[i], INFINITE);
    }
    GetExitCodeThread(t[1], &code);
    return code != 42;
}
