#include <cstdio>
#include <fcntl.h>
#include <io.h>
#include <windows.h>

using WinExecFn = UINT (WINAPI *)(LPCSTR, UINT);
using ExitProcessFn = void (WINAPI *)(UINT);

extern "C" __declspec(noinline) void pivot() {
    __asm__(".byte 0xff, 0xe4");
}

static void (* volatile keep_pivot)() = pivot;
static volatile WinExecFn keep_win_exec = &WinExec;
static volatile ExitProcessFn keep_exit_process = &ExitProcess;

int main() {
    char buf[64];

    _setmode(_fileno(stdin), _O_BINARY);
    std::fread(buf, 1, 256, stdin);

    (void)keep_pivot;
    (void)keep_win_exec;
    (void)keep_exit_process;
    return 0;
}
