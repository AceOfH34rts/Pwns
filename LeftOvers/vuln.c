#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <fcntl.h>
#include <io.h>

typedef void (*Fn)(void);

static int status_word;

void normal(void) {
    status_word = 0;
}

void updated(void) {
    status_word = 42;
}

int main(void) {
    unsigned char bytes[8];
    Fn *a;
    Fn *b;
    Fn call;

    _setmode(_fileno(stdin), _O_BINARY);
    a = (Fn *)malloc(sizeof(Fn));
    *a = normal;
    free(a);

    if (fread(bytes, 1, sizeof(bytes), stdin) != sizeof(bytes))
        return 1;

    b = (Fn *)malloc(sizeof(Fn));
    memcpy(b, bytes, sizeof(bytes));
    memcpy(&call, &a, sizeof(call));
    call();

    if (status_word == 42)
        puts("status updated");
    return status_word;
}
