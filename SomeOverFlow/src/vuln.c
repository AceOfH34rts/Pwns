

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "lab_config.h"

__asm__(
    ".globl stack_pivot\n"
    "stack_pivot:\n"
    ".byte 0xff, 0xe4\n"
);

#ifdef _WIN32
#include <windows.h>

static FARPROC volatile keepWinExec = (FARPROC)WinExec;
static FARPROC volatile keepExitProcess = (FARPROC)ExitProcess;
#endif

static void vulnerable(const unsigned char *src, size_t len)
{
    unsigned char frame[LAB_BUF_SIZE];

    memcpy(frame, src, len);
    printf("copied %lu bytes into a %u-byte frame\n",
           (unsigned long)len, (unsigned)LAB_BUF_SIZE);
}

int main(void)
{
    unsigned int len = 0U;
    unsigned char *payload;

    setvbuf(stdin, NULL, _IONBF, 0);
    setvbuf(stdout, NULL, _IONBF, 0);

    fputs("length: ", stdout);
    if (scanf("%u", &len) != 1) {
        return 1;
    }
    (void)getchar();

    if (len == 0U || len > LAB_MAX_INPUT) {
        fputs("length out of range\n", stderr);
        return 2;
    }

    payload = (unsigned char *)malloc((size_t)len);
    if (payload == NULL) {
        return 3;
    }
    if (fread(payload, 1, (size_t)len, stdin) != (size_t)len) {
        free(payload);
        return 4;
    }

    vulnerable(payload, (size_t)len);
    free(payload);
    return 0;
}
