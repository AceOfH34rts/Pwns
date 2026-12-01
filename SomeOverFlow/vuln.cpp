#include <winsock2.h>
#include <windows.h>

void* const api_win = reinterpret_cast<void*>(WinExec);
void* const api_exit = reinterpret_cast<void*>(ExitProcess);

static void handle(SOCKET s) {
    char buf[64];
    unsigned long long info[2] = {
        reinterpret_cast<unsigned long long>(&handle),
        reinterpret_cast<unsigned long long>(buf)
    };
    send(s, reinterpret_cast<char*>(info), sizeof(info), 0);
    unsigned len = 0;
    recv(s, reinterpret_cast<char*>(&len), sizeof(len), 0);
    recv(s, buf, len, 0);
}

int main() {
    WSADATA w;
    if (WSAStartup(MAKEWORD(2, 2), &w)) return 1;
    SOCKET srv = socket(AF_INET, SOCK_STREAM, 0);
    sockaddr_in a{};
    a.sin_family = AF_INET;
    a.sin_port = htons(4444);
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    bind(srv, reinterpret_cast<sockaddr*>(&a), sizeof(a));
    listen(srv, 1);
    SOCKET c = accept(srv, 0, 0);
    handle(c);
    closesocket(c);
    closesocket(srv);
    WSACleanup();
    return 0;
}
