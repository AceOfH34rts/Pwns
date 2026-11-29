#include <cstdio>

static int status_word;

int main() {
    char buf[64];

    _set_printf_count_output(1);
    if (!std::fgets(buf, sizeof(buf), stdin))
        return 1;

    std::printf(buf, 0, &status_word);
    return status_word;
}
