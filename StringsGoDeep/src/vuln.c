#include <stdio.h>

int status_word = 0;

void log_event(const char *fmt, int *status)
{
    printf(fmt, status);
}

int main(void)
{
    char input[512];
    unsigned long requested = 0;
    size_t received = 0;

    if (scanf("%lu", &requested) != 1) {
        return 2;
    }
    if (getchar() == EOF) {
        return 3;
    }
    if (requested >= sizeof(input)) {
        return 4;
    }
    received = fread(input, 1, (size_t)requested, stdin);
    if (received != (size_t)requested) {
        return 5;
    }
    input[received] = '\0';
    log_event(input, &status_word);
    if (status_word == 42) {
        printf("\nstatus verified\n");
        return 42;
    }
    printf("\nstatus unchanged\n");
    return 0;
}
