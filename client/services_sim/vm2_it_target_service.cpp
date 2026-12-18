#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

#include <cerrno>
#include <csignal>
#include <cstring>
#include <iostream>
#include <string>

int main(int argc, char** argv) {
    uint16_t port = 8080;
    if (argc >= 2) port = static_cast<uint16_t>(std::stoi(argv[1]));

    int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    int opt = 1;
    ::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = INADDR_ANY;
    addr.sin_port = htons(port);
    if (::bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0 || ::listen(fd, 32) != 0) {
        std::cerr << "[vm2-it-target] Failed to bind :" << port << "\n";
        return 1;
    }
    std::cout << "[vm2-it-target] Listening on TCP :" << port << " (GET /health, POST /api/debug/wx-trigger)\n";

    while (true) {
        int cfd = ::accept(fd, nullptr, nullptr);
        if (cfd < 0) continue;
        char buf[1024]{};
        const ssize_t n = ::recv(cfd, buf, sizeof(buf) - 1, 0);
        std::string req(buf, n > 0 ? static_cast<std::size_t>(n) : 0);
        std::string resp = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 27\r\n\r\n{\"status\":\"vm2_it_healthy\"}";

        if (req.find("/api/debug/wx-trigger") != std::string::npos) {
            pid_t child = ::fork();
            if (child == 0) {
                // Controlled W^X anonymous RWX mapping -> blocked by BPF-LSM (-EACCES) or SIGKILL fallback
                errno = 0;
                void* p = ::mmap(nullptr, 4096, PROT_READ | PROT_WRITE | PROT_EXEC,
                                 MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
                if (p == MAP_FAILED) {
                    const int err = errno;
                    _exit(err == EACCES ? EACCES : 1);
                }
                std::memset(p, 0x90, 64);
                ::sleep(5);
                _exit(0);
            } else if (child > 0) {
                int status = 0;
                pid_t wr = 0;
                for (int attempt = 0; attempt < 60; ++attempt) {
                    ::usleep(10000);
                    wr = ::waitpid(child, &status, WNOHANG);
                    if (wr == child) {
                        break;
                    }
                }
                const bool killed = (wr == child && WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL);
                const bool pre_exec_blocked = (wr == child && WIFEXITED(status) && WEXITSTATUS(status) == EACCES);
                std::string body;
                if (pre_exec_blocked) {
                    body = R"({"wx_probe":"CONTAINED_BY_BPF_LSM_EACCES","pre_exec_blocked":true,"toctou_window_us":0.0,"survival":false})";
                } else if (killed) {
                    body = R"({"wx_probe":"CONTAINED_BY_SIGKILL","pre_exec_blocked":false,"survival":false})";
                } else {
                    body = R"({"wx_probe":"SPAWNED_MONITORING","survival":true})";
                }
                resp = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: " +
                       std::to_string(body.size()) + "\r\n\r\n" + body;
            }
        }
        (void)::send(cfd, resp.data(), resp.size(), MSG_NOSIGNAL);
        ::close(cfd);
    }
}