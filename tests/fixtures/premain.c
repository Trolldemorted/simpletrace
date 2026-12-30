// PE32 fixture with code that runs before the entry point: a TLS callback and,
// through dll.c, a DllMain. argv[1] diverges at run time.
// With -DREWRITE it plays the rewrite: other code layout, and MATCH_FUNCTION
// records whose original addresses are passed in as ORIG_* macros. With -DDIAG,
// it also calls a function that the original does not have.
#include <windows.h>
#include <stdio.h>
#include <string.h>

__declspec(dllimport) int dll_add(int a, int b);

__declspec(noinline) int leaf(int x) { __asm__(""); return x + 1; }
__declspec(noinline) int other(int x) { __asm__(""); return x + 2; }
int (*volatile fp)(int) = leaf;
volatile int before_main;

void NTAPI tls_callback(PVOID module, DWORD reason, PVOID reserved)
{
    if (reason == DLL_PROCESS_ATTACH)
        before_main = leaf(1) + fp(2);
}
#ifdef __GNUC__
__attribute__((section(".CRT$XLB"), used)) PIMAGE_TLS_CALLBACK tls_entry = tls_callback;
#endif

// Exists only in some rewrites, without a record.
#ifdef DIAG
static LONG WINAPI on_crash(EXCEPTION_POINTERS *e) { return EXCEPTION_CONTINUE_SEARCH; }
__declspec(noinline) void diag_inner(void) { __asm__(""); }
__declspec(noinline) void diag_install(void)
{
    SetUnhandledExceptionFilter(on_crash);
    before_main += leaf(0) - 1;
    diag_inner();
}
#else
#define diag_install()
#endif

__declspec(noinline) int traced(int n)
{
    diag_install();
    return leaf(n) + fp(n) + dll_add(n, 1);
}

__declspec(noinline) void finish(void) { __asm__(""); }

#ifdef REWRITE
struct match_function { void *rewrite_address; unsigned original_rva; };
#define MATCH_FUNCTION(orig, name) \
    __attribute__((section(".matchfn"), used)) static const struct match_function match_##name = {name, orig}
MATCH_FUNCTION(ORIG_LEAF, leaf);
MATCH_FUNCTION(ORIG_TRACED, traced);
MATCH_FUNCTION(ORIG_TLS, tls_callback);
MATCH_FUNCTION(ORIG_FINISH, finish);
#endif

int main(int argc, char **argv)
{
    if (argc > 1 && !strcmp(argv[1], "diverge"))
        fp = other;
    int result = traced(3);
    finish();
    printf("%d %d\n", before_main, result);
    return 0;
}
