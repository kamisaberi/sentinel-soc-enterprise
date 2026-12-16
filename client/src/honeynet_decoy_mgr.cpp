#include "agent/honeynet_decoy_mgr.hpp"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <array>
#include <cmath>
#include <cstring>

namespace sentinel_agent {

HoneyNetDecoyMgr::~HoneyNetDecoyMgr() {
    stop_all();
}

float HoneyNetDecoyMgr::compute_shannon_entropy(const std::string& data) {
    if (data.empty()) return 0.0f;
    std::array<uint32_t, 256> freq{};
    for (unsigned char c : data) freq[c]++;
    double h = 0.0;
    const double n = static_cast<double>(data.size());
    for (uint32_t f : freq) {
        if (f > 0) {
            const double p = static_cast<double>(f) / n;
            h -= p * std::log2(p);
        }
    }
    return static_cast<float>(h);
}

bool HoneyNetDecoyMgr::start_decoy(uint16_t port,
                                   const std::string& service_name,
                                   const std::string& banner,
                                   HitCallback cb) {
    int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return false;

    int opt = 1;
    ::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    timeval tv{};
    tv.tv_sec = 0;
    tv.tv_usec = 250000;
    ::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = INADDR_ANY;
    addr.sin_port = htons(port);

    if (::bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0 || ::listen(fd, 16) != 0) {
        ::close(fd);
        return false;
    }

    running_.store(true, std::memory_order_release);
    listen_fds_.push_back(fd);

    threads_.emplace_back([this, fd, port, service_name, banner, cb = std::move(cb)]() {
        while (running_.load(std::memory_order_acquire)) {
            sockaddr_in peer{};
            socklen_t plen = sizeof(peer);
            int cfd = ::accept(fd, reinterpret_cast<sockaddr*>(&peer), &plen);
            if (cfd < 0) continue;

            timeval ctv{};
            ctv.tv_sec = 1;
            ::setsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, &ctv, sizeof(ctv));

            if (!banner.empty()) {
                (void)::send(cfd, banner.data(), banner.size(), MSG_NOSIGNAL);
            }
            char buf[512]{};
            const ssize_t n = ::recv(cfd, buf, sizeof(buf) - 1, 0);
            ::close(cfd);

            char ip_buf[INET_ADDRSTRLEN]{};
            ::inet_ntop(AF_INET, &peer.sin_addr, ip_buf, sizeof(ip_buf));

            HoneyNetHit hit;
            hit.attacker_ip = ip_buf;
            hit.decoy_port = port;
            hit.decoy_service = service_name;
            if (n > 0) hit.sample_payload.assign(buf, static_cast<std::size_t>(n));
            hit.shannon_entropy = compute_shannon_entropy(hit.sample_payload);

            total_lures_.fetch_add(1, std::memory_order_relaxed);
            if (cb) cb(hit);
        }
    });
    return true;
}

void HoneyNetDecoyMgr::stop_all() {
    running_.store(false, std::memory_order_release);
    for (int fd : listen_fds_) {
        ::shutdown(fd, SHUT_RDWR);
        ::close(fd);
    }
    for (auto& t : threads_) {
        if (t.joinable()) t.join();
    }
    listen_fds_.clear();
    threads_.clear();
}

} // namespace sentinel_agent
