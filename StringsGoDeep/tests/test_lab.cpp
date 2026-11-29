#include "../src/lab_io.hpp"

#include <cstdio>
#include <cstring>
#include <string>

static int failures = 0;

static void check(bool ok, const char *name)
{
    if (ok) {
        std::printf("ok: %s\n", name);
    } else {
        std::printf("FAIL: %s\n", name);
        ++failures;
    }
}

int main()
{
    const std::string payload = "%1$042d%1$n";
    const char expected[] = {'%', '1', '$', '0', '4', '2', 'd', '%', '1', '$', 'n'};

    bool bytes_ok = payload.size() == sizeof(expected);
    for (std::string::size_type i = 0; bytes_ok && i < sizeof(expected); ++i) {
        bytes_ok = payload[i] == expected[i];
    }
    check(bytes_ok, "payload bytes");

    char buf[128];
    std::string width_format = payload.substr(0, 7);
    int width = std::snprintf(buf, sizeof(buf), width_format.c_str(), 7);
    check(width == 42, "width return value");
    check(std::strlen(buf) == 42, "width output length");
    bool padded = true;
    for (std::string::size_type i = 0; i + 1 < 42; ++i) {
        if (buf[i] != '0') {
            padded = false;
        }
    }
    check(padded, "width zero padding");

    std::string output;
    int code = -1;
    bool exited = false;
    bool ran = run_target(payload, output, code, exited);
    check(ran, "target launch");
    check(exited, "normal exit");
    check(code == 42, "exit status");
    check(output.find("status verified") != std::string::npos, "diagnostic output");
    check(output.size() >= 42, "payload output length");

    std::string narrow;
    int narrow_code = -1;
    bool narrow_exited = false;
    bool narrow_ran = run_target("%1$042d", narrow, narrow_code, narrow_exited);
    check(narrow_ran && narrow_exited && narrow_code == 0, "width only run");
    if (narrow.size() >= 42) {
        bool digits_only = true;
        for (std::string::size_type i = 0; i < 42; ++i) {
            if (narrow[i] < '0' || narrow[i] > '9') {
                digits_only = false;
            }
        }
        check(digits_only, "width only prefix");
    } else {
        check(false, "width only prefix");
    }

    if (failures != 0) {
        return 1;
    }
    std::printf("all checks passed\n");
    return 0;
}
