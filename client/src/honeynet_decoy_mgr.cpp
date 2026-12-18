#include "agent/honeynet_decoy_mgr.hpp"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cmath>
#include <cstdio>
#include <cstring>

namespace sentinel_agent {

namespace {
struct Deriv {
    double dT;
    double dP;
    double dV;
};

Deriv eval_plant_derivatives(double T, double P, double V,
                               double heater_u, double pump_u, double valve_u) {
    const double dT = 18.0 * heater_u - 0.15 * (T - 25.0) * (0.6 + pump_u) - 1.5 * valve_u;
    const double dP = 60.0 * pump_u - 65.0 * valve_u * std::sqrt(std::max(1.0, P) / 80.0) +
                      0.35 * (T - 64.5) - 0.12 * (P - 80.0);
    const double dV = 1400.0 * pump_u - 1.25 * V + 4.0 * std::max(0.0, T - 85.0);
    return Deriv{dT, dP, dV};
}

void write_u16_be(std::vector<uint8_t>& out, uint16_t val) {
    out.push_back(static_cast<uint8_t>((val >> 8) & 0xFF));
    out.push_back(static_cast<uint8_t>(val & 0xFF));
}

uint16_t read_u16_be(const std::vector<uint8_t>& buf, std::size_t off) {
    return static_cast<uint16_t>((static_cast<uint16_t>(buf[off]) << 8) | buf[off + 1]);
}
} // namespace

HoneyNetDecoyMgr::~HoneyNetDecoyMgr() {
    stop_all();
}

void HoneyNetDecoyMgr::step_plant_rk4(VirtualPlantState& st, double dt_sec) {
    const double dt = std::clamp(dt_sec, 0.001, 0.5);
    const double h = st.heater_power;
    const double p = st.pump_speed;
    const double v = st.valve_opening;

    const Deriv k1 = eval_plant_derivatives(st.temperature_c, st.pressure_psi, st.vibration_rpm, h, p, v);
    const Deriv k2 = eval_plant_derivatives(st.temperature_c + 0.5 * dt * k1.dT,
                                            st.pressure_psi + 0.5 * dt * k1.dP,
                                            st.vibration_rpm + 0.5 * dt * k1.dV, h, p, v);
    const Deriv k3 = eval_plant_derivatives(st.temperature_c + 0.5 * dt * k2.dT,
                                            st.pressure_psi + 0.5 * dt * k2.dP,
                                            st.vibration_rpm + 0.5 * dt * k2.dV, h, p, v);
    const Deriv k4 = eval_plant_derivatives(st.temperature_c + dt * k3.dT,
                                            st.pressure_psi + dt * k3.dP,
                                            st.vibration_rpm + dt * k3.dV, h, p, v);

    st.temperature_c = std::clamp(st.temperature_c + (dt / 6.0) * (k1.dT + 2.0 * k2.dT + 2.0 * k3.dT + k4.dT), 15.0, 450.0);
    st.pressure_psi = std::clamp(st.pressure_psi + (dt / 6.0) * (k1.dP + 2.0 * k2.dP + 2.0 * k3.dP + k4.dP), 5.0, 500.0);
    st.vibration_rpm = std::clamp(st.vibration_rpm + (dt / 6.0) * (k1.dV + 2.0 * k2.dV + 2.0 * k3.dV + k4.dV), 0.0, 6000.0);
}

std::vector<uint8_t> HoneyNetDecoyMgr::process_modbus_pdu(
    VirtualPlantState& st,
    const std::vector<uint8_t>& req,
    uint8_t& out_fc) {
    out_fc = 0;
    if (req.size() < 8) return {};

    const uint16_t tx_id = read_u16_be(req, 0);
    const uint16_t proto_id = read_u16_be(req, 2);
    const uint8_t unit_id = req[6];
    const uint8_t fc = req[7];
    out_fc = fc;

    if (proto_id != 0x0000) return {};

    if ((fc == 0x03 || fc == 0x04) && req.size() >= 12) {
        for (int i = 0; i < 4; ++i) step_plant_rk4(st, 0.125);
        const uint16_t start_reg = read_u16_be(req, 8);
        const uint16_t qty = std::clamp<uint16_t>(read_u16_be(req, 10), 1, 16);

        const uint16_t cbf_scaled = static_cast<uint16_t>(
            std::clamp((120.0 - st.temperature_c) / 120.0, 0.0, 1.0) * 1000.0);
        const std::array<uint16_t, 8> regs = {
            static_cast<uint16_t>(std::clamp(st.temperature_c * 10.0, 0.0, 65535.0)),
            static_cast<uint16_t>(std::clamp(st.pressure_psi * 10.0, 0.0, 65535.0)),
            static_cast<uint16_t>(std::clamp(st.vibration_rpm, 0.0, 65535.0)),
            static_cast<uint16_t>(std::clamp(st.heater_power * 100.0, 0.0, 65535.0)),
            static_cast<uint16_t>(std::clamp(st.pump_speed * 100.0, 0.0, 65535.0)),
            static_cast<uint16_t>(std::clamp(st.valve_opening * 100.0, 0.0, 65535.0)),
            cbf_scaled,
            0x0001U
        };

        std::vector<uint8_t> resp;
        write_u16_be(resp, tx_id);
        write_u16_be(resp, 0x0000);
        write_u16_be(resp, static_cast<uint16_t>(3 + qty * 2));
        resp.push_back(unit_id);
        resp.push_back(fc);
        resp.push_back(static_cast<uint8_t>(qty * 2));
        for (uint16_t k = 0; k < qty; ++k) {
            const std::size_t ridx = (static_cast<std::size_t>(start_reg) + k) % regs.size();
            write_u16_be(resp, regs[ridx]);
        }
        return resp;
    }

    if (fc == 0x05 && req.size() >= 12) {
        const uint16_t coil = read_u16_be(req, 8);
        const uint16_t val = read_u16_be(req, 10);
        const bool on = (val == 0xFF00);
        if (coil == 0) st.heater_power = on ? 1.45 : 0.15;
        else if (coil == 1) st.pump_speed = on ? 1.25 : 0.25;
        else st.valve_opening = on ? 0.95 : 0.08;
        for (int i = 0; i < 8; ++i) step_plant_rk4(st, 0.20);
        return std::vector<uint8_t>(req.begin(), req.begin() + 12);
    }

    if (fc == 0x06 && req.size() >= 12) {
        const uint16_t reg = read_u16_be(req, 8);
        const uint16_t val = read_u16_be(req, 10);
        const double scaled = std::clamp(static_cast<double>(val) / 100.0, 0.0, 1.8);
        if (reg == 0) st.heater_power = scaled;
        else if (reg == 1) st.pump_speed = scaled;
        else st.valve_opening = scaled;
        for (int i = 0; i < 8; ++i) step_plant_rk4(st, 0.20);
        return std::vector<uint8_t>(req.begin(), req.begin() + 12);
    }

    if ((fc == 0x0F || fc == 0x10) && req.size() >= 13) {
        const uint16_t start = read_u16_be(req, 8);
        const uint16_t qty = read_u16_be(req, 10);
        if (fc == 0x10 && req.size() >= 15) {
            const uint16_t val = read_u16_be(req, 13);
            const double scaled = (val > 500) ? std::clamp(static_cast<double>(val) / 6000.0, 0.2, 1.6)
                                              : std::clamp(static_cast<double>(val) / 100.0, 0.0, 1.6);
            if (start == 0) st.heater_power = scaled;
            else if (start == 1) st.pump_speed = scaled;
            else st.valve_opening = scaled;
        } else {
            st.heater_power = 1.40;
            st.valve_opening = 0.12;
        }
        for (int i = 0; i < 8; ++i) step_plant_rk4(st, 0.20);
        std::vector<uint8_t> resp;
        write_u16_be(resp, tx_id);
        write_u16_be(resp, 0x0000);
        write_u16_be(resp, 0x0006);
        resp.push_back(unit_id);
        resp.push_back(fc);
        write_u16_be(resp, start);
        write_u16_be(resp, qty);
        return resp;
    }

    // Standard Modbus Illegal Function exception response (fc | 0x80)
    std::vector<uint8_t> exc;
    write_u16_be(exc, tx_id);
    write_u16_be(exc, 0x0000);
    write_u16_be(exc, 0x0003);
    exc.push_back(unit_id);
    exc.push_back(static_cast<uint8_t>(fc | 0x80));
    exc.push_back(0x01);
    return exc;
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

VirtualPlantState HoneyNetDecoyMgr::current_twin_state() const {
    std::lock_guard<std::mutex> lock(twin_mu_);
    return twin_state_;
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

    const bool is_modbus_decoy = (service_name.find("modbus") != std::string::npos);

    threads_.emplace_back([this, fd, port, service_name, banner, is_modbus_decoy, cb = std::move(cb)]() {
        while (running_.load(std::memory_order_acquire)) {
            sockaddr_in peer{};
            socklen_t plen = sizeof(peer);
            int cfd = ::accept(fd, reinterpret_cast<sockaddr*>(&peer), &plen);
            if (cfd < 0) continue;

            if (!banner.empty()) {
                (void)::send(cfd, banner.data(), banner.size(), MSG_NOSIGNAL);
            }

            std::string first_payload;
            uint32_t turns = 0;
            uint8_t last_fc = 0;
            VirtualPlantState snapshot_state = current_twin_state();

            for (int turn = 0; turn < 16 && running_.load(std::memory_order_acquire); ++turn) {
                timeval ctv{};
                if (turn == 0) {
                    ctv.tv_sec = 1;
                    ctv.tv_usec = 0;
                } else {
                    ctv.tv_sec = 0;
                    ctv.tv_usec = 300000;
                }
                ::setsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, &ctv, sizeof(ctv));

                char buf[512]{};
                const ssize_t n = ::recv(cfd, buf, sizeof(buf) - 1, 0);
                if (n <= 0) break;

                ++turns;
                const std::string chunk(buf, static_cast<std::size_t>(n));
                if (first_payload.empty()) first_payload = chunk;

                if (is_modbus_decoy && n >= 8) {
                    std::vector<uint8_t> req_bytes(
                        reinterpret_cast<const uint8_t*>(buf),
                        reinterpret_cast<const uint8_t*>(buf) + n);
                    std::vector<uint8_t> reply;
                    uint8_t fc = 0;
                    {
                        std::lock_guard<std::mutex> lock(twin_mu_);
                        reply = process_modbus_pdu(twin_state_, req_bytes, fc);
                        snapshot_state = twin_state_;
                    }
                    if (fc != 0) last_fc = fc;
                    if (!reply.empty()) {
                        (void)::send(cfd, reply.data(), reply.size(), MSG_NOSIGNAL);
                    }
                } else if (!banner.empty() && chunk.rfind("SSH-", 0) != 0) {
                    // Interactive shell command trap reflecting live synthetic RK4 twin telemetry
                    VirtualPlantState st = current_twin_state();
                    char shell_out[256]{};
                    std::snprintf(shell_out, sizeof(shell_out),
                                  "plc-gw-01: reactor_temp=%.2fC pressure=%.2fPSI rpm=%.0f mode=REMOTE_AUTO\r\n",
                                  st.temperature_c, st.pressure_psi, st.vibration_rpm);
                    (void)::send(cfd, shell_out, std::strlen(shell_out), MSG_NOSIGNAL);
                }
            }

            ::close(cfd);

            char ip_buf[INET_ADDRSTRLEN]{};
            ::inet_ntop(AF_INET, &peer.sin_addr, ip_buf, sizeof(ip_buf));

            HoneyNetHit hit;
            hit.attacker_ip = ip_buf;
            hit.decoy_port = port;
            hit.decoy_service = service_name;
            hit.sample_payload = first_payload;
            hit.shannon_entropy = compute_shannon_entropy(hit.sample_payload);
            hit.turns_entrapped = std::max<uint32_t>(1, turns);
            hit.modbus_fc = last_fc;
            hit.virtual_temp_c = snapshot_state.temperature_c;
            hit.virtual_pressure_psi = snapshot_state.pressure_psi;
            hit.virtual_vibration_rpm = snapshot_state.vibration_rpm;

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