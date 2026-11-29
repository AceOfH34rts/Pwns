#ifndef LAB_IO_HPP
#define LAB_IO_HPP

#include <cstddef>
#include <cstdio>
#include <string>
#include <sys/wait.h>
#include <unistd.h>

inline bool write_all(int fd, const char *data, size_t len)
{
    size_t offset = 0;
    while (offset < len) {
        ssize_t written = write(fd, data + offset, len - offset);
        if (written <= 0) {
            return false;
        }
        offset += static_cast<size_t>(written);
    }
    return true;
}

inline bool run_target(const std::string &payload, std::string &output, int &code, bool &exited)
{
    int input_pipe[2];
    int output_pipe[2];
    if (pipe(input_pipe) != 0) {
        return false;
    }
    if (pipe(output_pipe) != 0) {
        close(input_pipe[0]);
        close(input_pipe[1]);
        return false;
    }
    pid_t child = fork();
    if (child < 0) {
        close(input_pipe[0]);
        close(input_pipe[1]);
        close(output_pipe[0]);
        close(output_pipe[1]);
        return false;
    }
    if (child == 0) {
        dup2(input_pipe[0], STDIN_FILENO);
        dup2(output_pipe[1], STDOUT_FILENO);
        close(input_pipe[0]);
        close(input_pipe[1]);
        close(output_pipe[0]);
        close(output_pipe[1]);
        execl("build/vuln", "vuln", static_cast<char *>(0));
        _exit(127);
    }
    close(input_pipe[0]);
    close(output_pipe[1]);
    char prefix[32];
    int prefix_len = snprintf(prefix, sizeof(prefix), "%zu\n", payload.size());
    bool sent = false;
    if (prefix_len > 0 && static_cast<size_t>(prefix_len) < sizeof(prefix)) {
        sent = write_all(input_pipe[1], prefix, static_cast<size_t>(prefix_len)) &&
               write_all(input_pipe[1], payload.data(), payload.size());
    }
    close(input_pipe[1]);
    char chunk[256];
    ssize_t got = 0;
    while ((got = read(output_pipe[0], chunk, sizeof(chunk))) > 0) {
        output.append(chunk, static_cast<size_t>(got));
    }
    close(output_pipe[0]);
    int status = 0;
    if (waitpid(child, &status, 0) != child) {
        return false;
    }
    exited = WIFEXITED(status) != 0;
    code = exited ? WEXITSTATUS(status) : -1;
    return sent;
}
#endif
