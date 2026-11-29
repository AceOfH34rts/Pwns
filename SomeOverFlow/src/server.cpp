

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
using Socket = SOCKET;
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>
using Socket = int;
#endif

namespace {

void usage(const char *argv0) {
    std::cerr << "usage: " << argv0 << " TARGET [PORT] [LISTEN_ADDR]\n"
              << "  default: port 4444, listen on 127.0.0.1\n";
}

struct TargetRun {
    std::string output;
    int exitCode;

    TargetRun(const std::string &out, int code) : output(out), exitCode(code) {}
};

TargetRun runTarget(const std::string &exe, const std::string &wire) {
#ifdef _WIN32
    HANDLE inRead = nullptr, inWrite = nullptr, outRead = nullptr, outWrite = nullptr;
    SECURITY_ATTRIBUTES sa{};
    sa.nLength = sizeof(sa);
    sa.bInheritHandle = TRUE;
    if (!CreatePipe(&inRead, &inWrite, &sa, 0) || !CreatePipe(&outRead, &outWrite, &sa, 0))
        throw std::runtime_error("CreatePipe failed");
    SetHandleInformation(inRead, HANDLE_FLAG_INHERIT, 0);
    SetHandleInformation(outWrite, HANDLE_FLAG_INHERIT, 0);
    STARTUPINFOA si{};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdInput = inRead;
    si.hStdOutput = outWrite;
    si.hStdError = outWrite;
    PROCESS_INFORMATION pi{};
    std::string cmd = "\"" + exe + "\"";
    std::vector<char> mutableCmd(cmd.begin(), cmd.end());
    mutableCmd.push_back('\0');
    if (!CreateProcessA(nullptr, mutableCmd.data(), nullptr, nullptr, TRUE, 0,
                        nullptr, nullptr, &si, &pi))
        throw std::runtime_error("CreateProcessA failed");
    CloseHandle(inRead);
    CloseHandle(outWrite);
    DWORD wrote = 0;
    WriteFile(inWrite, wire.data(), static_cast<DWORD>(wire.size()), &wrote, nullptr);
    CloseHandle(inWrite);
    std::string out;
    char buf[4096];
    DWORD got = 0;
    while (ReadFile(outRead, buf, sizeof(buf), &got, nullptr) && got > 0)
        out.append(buf, got);
    WaitForSingleObject(pi.hProcess, INFINITE);
    DWORD code = 0;
    if (!GetExitCodeProcess(pi.hProcess, &code)) code = static_cast<DWORD>(-1);
    CloseHandle(pi.hProcess);
    CloseHandle(pi.hThread);
    CloseHandle(outRead);
    return {out, static_cast<int>(code)};
#else
    int inPipe[2], outPipe[2];
    if (pipe(inPipe) != 0 || pipe(outPipe) != 0) throw std::runtime_error("pipe failed");
    const pid_t pid = fork();
    if (pid < 0) throw std::runtime_error("fork failed");
    if (pid == 0) {
        dup2(inPipe[0], STDIN_FILENO);
        dup2(outPipe[1], STDOUT_FILENO);
        dup2(outPipe[1], STDERR_FILENO);
        close(inPipe[0]); close(inPipe[1]); close(outPipe[0]); close(outPipe[1]);
        execl(exe.c_str(), exe.c_str(), static_cast<char *>(nullptr));
        _exit(127);
    }
    close(inPipe[0]);
    close(outPipe[1]);
    std::size_t sent = 0;
    while (sent < wire.size()) {
        const ssize_t n = write(inPipe[1], wire.data() + sent, wire.size() - sent);
        if (n <= 0) break;
        sent += static_cast<std::size_t>(n);
    }
    close(inPipe[1]);
    std::string out;
    char buf[4096];
    ssize_t n;
    while ((n = read(outPipe[0], buf, sizeof(buf))) > 0)
        out.append(buf, static_cast<std::size_t>(n));
    close(outPipe[0]);
    int status = 0;
    waitpid(pid, &status, 0);
    const int code = WIFEXITED(status) ? WEXITSTATUS(status) : -1;
    return {out, code};
#endif
}

}

int main(int argc, char **argv) {
    if (argc < 2 || argc > 4) { usage(argv[0]); return 2; }
    const std::string exe = argv[1];
    const int port = argc > 2 ? std::atoi(argv[2]) : 4444;
    const std::string listenAddr = argc > 3 ? argv[3] : "127.0.0.1";

#ifdef _WIN32
    WSADATA wsa{};
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) return 2;
    struct WsaGuard { ~WsaGuard() { WSACleanup(); } } guard;
#endif
    try {
        const Socket srv = socket(AF_INET, SOCK_STREAM, 0);
#ifdef _WIN32
        if (srv == INVALID_SOCKET) throw std::runtime_error("socket failed");
#else
        if (srv < 0) throw std::runtime_error("socket failed");
#endif
        int yes = 1;
        setsockopt(srv, SOL_SOCKET, SO_REUSEADDR, reinterpret_cast<const char *>(&yes), sizeof(yes));
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_port = htons(static_cast<std::uint16_t>(port));
        if (inet_pton(AF_INET, listenAddr.c_str(), &addr.sin_addr) != 1)
            throw std::runtime_error("invalid listen address");
        if (bind(srv, reinterpret_cast<sockaddr *>(&addr), sizeof(addr)) != 0)
            throw std::runtime_error("bind failed");
        if (listen(srv, 4) != 0) throw std::runtime_error("listen failed");
        std::cerr << "[*] listening on " << listenAddr << ':' << port << " -> " << exe << '\n';

        const Socket client = accept(srv, nullptr, nullptr);
#ifdef _WIN32
        if (client == INVALID_SOCKET) throw std::runtime_error("accept failed");
#else
        if (client < 0) throw std::runtime_error("accept failed");
#endif
        std::string wire;
        char buf[4096];
        for (;;) {
#ifdef _WIN32
            const int n = recv(client, buf, sizeof(buf), 0);
#else
            const ssize_t n = recv(client, buf, sizeof(buf), 0);
#endif
            if (n <= 0) break;
            wire.append(buf, static_cast<std::size_t>(n));
        }
        const TargetRun run = runTarget(exe, wire);

        const std::string reply = std::to_string(run.exitCode) + "\n" + run.output;
        std::size_t sent = 0;
        while (sent < reply.size()) {
#ifdef _WIN32
            const int n = send(client, reply.data() + sent, static_cast<int>(reply.size() - sent), 0);
#else
            const ssize_t n = send(client, reply.data() + sent, reply.size() - sent, 0);
#endif
            if (n <= 0) break;
            sent += static_cast<std::size_t>(n);
        }
#ifdef _WIN32
        closesocket(client);
        closesocket(srv);
#else
        close(client);
        close(srv);
#endif
        return 0;
    } catch (const std::exception &e) {
        std::cerr << "[-] " << e.what() << '\n';
        return 2;
    }
}
