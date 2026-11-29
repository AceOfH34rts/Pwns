#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

uint64_t status_word = 0;

int main(void) {
    char *a;
    char *b;
    char *c;
    char *d;
    char *uaf;
    unsigned long len;
    char buf[64];
    size_t got;

    setvbuf(stdout, NULL, _IONBF, 0);
    setvbuf(stdin, NULL, _IONBF, 0);

    a = (char *)malloc(0x40);
    b = (char *)malloc(0x40);
    if (a == NULL || b == NULL) {
        return 1;
    }

    printf("chunk: %p\n", (void *)a);

    uaf = a;
    free(b);
    free(a);

    if (fgets(buf, sizeof(buf), stdin) == NULL) {
        return 1;
    }
    len = strtoul(buf, NULL, 10);
    if (len == 0 || len > 64) {
        return 1;
    }
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wuse-after-free"
    got = fread(uaf, 1, len, stdin);
#pragma GCC diagnostic pop
    if (got != len) {
        return 1;
    }

    c = (char *)malloc(0x40);
    d = (char *)malloc(0x40);
    if (c == NULL || d == NULL) {
        return 1;
    }

    *(uint64_t *)d = 42;

    if (status_word == 42) {
        puts("status updated");
        return 42;
    }

    return 0;
}
