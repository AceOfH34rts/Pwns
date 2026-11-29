#include <stdio.h>

static int status_word;

int main(void) {
    char buf[64];

    _set_printf_count_output(1);
    if (!fgets(buf, sizeof(buf), stdin))
        return 1;

    printf(buf, 0, &status_word);

    if (status_word == 42) {
        puts("status updated");
        return 42;
    }
    return 0;
}
