#include <winsock2.h>
#include <windows.h>
#include <cstdio>
#include <cstring>

void* const api_win = reinterpret_cast<void*>(WinExec);
void* const api_exit = reinterpret_cast<void*>(ExitProcess);

static bool recv_all(SOCKET s, char* p, int n) {
    while (n > 0) {
        int r = recv(s, p, n, 0);
        if (r <= 0) return false;
        p += r;
        n -= r;
    }
    return true;
}

static bool send_all(SOCKET s, const char* p, int n) {
    while (n > 0) {
        int r = send(s, p, n, 0);
        if (r <= 0) return false;
        p += r;
        n -= r;
    }
    return true;
}

static void handle(SOCKET s) {
    char buf[64];
    unsigned long long info[2] = {
        reinterpret_cast<unsigned long long>(&handle),
        reinterpret_cast<unsigned long long>(buf)
    };
    if (!send_all(s, reinterpret_cast<const char*>(info), sizeof(info))) return;
    unsigned len = 0;
    if (!recv_all(s, reinterpret_cast<char*>(&len), sizeof(len))) return;
    recv_all(s, buf, static_cast<int>(len));
}

int main(int argc, char** argv) {
    WSADATA w;
    if (WSAStartup(MAKEWORD(2, 2), &w)) return 1;
    char user[128] = {};
    DWORD n = sizeof(user);
    GetUserNameA(user, &n);
    std::printf("[service] user=%s pid=%lu\n", user, GetCurrentProcessId());
    std::fflush(stdout);
    const bool any = argc > 1 && std::strcmp(argv[1], "--any") == 0;
    SOCKET srv = socket(AF_INET, SOCK_STREAM, 0);
    sockaddr_in a{};
    a.sin_family = AF_INET;
    a.sin_port = htons(4444);
    a.sin_addr.s_addr = htonl(any ? INADDR_ANY : INADDR_LOOPBACK);
    bind(srv, reinterpret_cast<sockaddr*>(&a), sizeof(a));
    listen(srv, 1);
    SOCKET c = accept(srv, 0, 0);
    handle(c);
    closesocket(c);
    closesocket(srv);
    WSACleanup();
    return 0;
}
