#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <io.h>

using Fn = void (*)();

static int status_word;

extern "C" void normal() {
    status_word = 0;
}

extern "C" void updated() {
    status_word = 42;
}

int main() {
    unsigned char bytes[8];
    Fn *a;
    Fn *b;
    Fn call;

    _setmode(_fileno(stdin), _O_BINARY);
    a = static_cast<Fn *>(std::malloc(sizeof(Fn)));
    *a = normal;
    std::free(a);

    if (std::fread(bytes, 1, sizeof(bytes), stdin) != sizeof(bytes))
        return 1;

    b = static_cast<Fn *>(std::malloc(sizeof(Fn)));
    std::memcpy(b, bytes, sizeof(bytes));
    std::memcpy(&call, &a, sizeof(call));
    call();

    return status_word;
}
