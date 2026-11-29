#include <stdio.h>
#include <fcntl.h>
#include <io.h>
#include <windows.h>

__declspec(noinline) void pivot(void) {
    __asm__(".byte 0xff, 0xe4");
}

static void (* volatile keep_pivot)(void) = pivot;
static volatile char *keep_win_exec = (volatile char *)&WinExec;
static volatile char *keep_exit_process = (volatile char *)&ExitProcess;

int main(void) {
    char buf[64];

    _setmode(_fileno(stdin), _O_BINARY);
    fread(buf, 1, 256, stdin);

    (void)keep_pivot;
    (void)keep_win_exec;
    (void)keep_exit_process;
    return 0;
}
