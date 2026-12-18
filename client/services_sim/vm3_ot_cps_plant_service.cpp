#include "agent/cps_guard_hub.hpp"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>
#include <nlohmann/json.hpp>

#include <atomic>
#include <cstring>
#include <iostream>
#include <mutex>
#include <thread>
#include <vector>

int main() {
    sentinel_agent::CpsGuardHub hub;
    std::mutex mu;
    sentinel_agent::PlantCbfState plant{};

    auto emit_agent_ipc = [](const std::string& peer_ip, uint16_t port, const std::string& domain,
                             const std::string& mitre, double lat_us, double cbf_h) {
        int ufd = ::socket(AF_INET, SOCK_DGRAM, 0);
        if (ufd < 0) return;
        sockaddr_in dst{};
        dst.sin_family = AF_INET;
        dst.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        dst.sin_port = htons(9105);
        std::string msg = nlohmann::json({
            {"attacker_ip", peer_ip}, {"port", port}, {"domain", domain},
            {"mitre", mitre}, {"latency_us", lat_us}, {"cbf_h", cbf_h}
        }).dump();
        (void)::sendto(ufd, msg.data(), msg.size(), 0, reinterpret_cast<sockaddr*>(&dst), sizeof(dst));
        ::close(ufd);
    };

    auto run_tcp_guard = [&](uint16_t port, const char* proto_name, bool is_modbus) {
        int fd = ::socket(AF_INET, SOCK_STREAM, 0);
        int opt = 1;
        ::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = INADDR_ANY;
        addr.sin_port = htons(port);
        if (::bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0 || ::listen(fd, 16) != 0) {
            std::cerr << "[vm3-ot-plant] Failed binding " << proto_name << " :" << port << "\n";
            return;
        }
        std::cout << "[vm3-ot-plant] Active " << proto_name << " guarded plant socket on TCP :" << port << "\n";
        while (true) {
            sockaddr_in peer{};
            socklen_t plen = sizeof(peer);
            int cfd = ::accept(fd, reinterpret_cast<sockaddr*>(&peer), &plen);
            if (cfd < 0) continue;
            char ip_buf[INET_ADDRSTRLEN]{};
            ::inet_ntop(AF_INET, &peer.sin_addr, ip_buf, sizeof(ip_buf));

            uint8_t buf[512]{};
            const ssize_t n = ::recv(cfd, buf, sizeof(buf), 0);
            if (n > 0) {
                std::lock_guard<std::mutex> lock(mu);
                auto span = std::span<const uint8_t>(buf, static_cast<std::size_t>(n));
                auto v = is_modbus ? hub.inspect_modbus(span) : hub.inspect_iec104(span);
                auto cbf = hub.evaluate_plant_cbf_adaptive(plant, v.allowed);
                const bool ok = v.allowed && cbf.safe;
                std::string reply = ok
                    ? ("ALLOW|" + v.guard_domain + "|lat_us=" + std::to_string(v.latency_us) + "\n")
                    : ("BLOCK|" + v.guard_domain + "|" + v.detail + "|cbf_h=" + std::to_string(cbf.h_margin) + "\n");
                (void)::send(cfd, reply.data(), reply.size(), MSG_NOSIGNAL);
                if (!ok) {
                    emit_agent_ipc(ip_buf, port, v.guard_domain, is_modbus ? "T0855" : "T0836", v.latency_us, cbf.h_margin);
                }
                if (v.airgap_tripped) hub.reset_all_airgaps();
            }
            ::close(cfd);
        }
    };

    std::thread t_modbus(run_tcp_guard, 5020, "MODBUS_TCP", true);
    std::thread t_iec104(run_tcp_guard, 2404, "IEC_104", false);
    t_modbus.join();
    t_iec104.join();
    return 0;
}