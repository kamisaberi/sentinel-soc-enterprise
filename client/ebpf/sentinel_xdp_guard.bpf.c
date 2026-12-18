// SPDX-License-Identifier: GPL-2.0
#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/in.h>
#include <linux/tcp.h>
#include <linux/udp.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

struct xdp_counters {
    __u64 rx_packets;
    __u64 dropped_packets;
    __u64 ot_port_packets;
    __u64 gtpu_packets;
};

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 65536);
    __type(key, __u32);   // IPv4 source address (network byte order)
    __type(value, __u64); // Drop count for this blocked IP
} blocked_ipv4_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct xdp_counters);
} xdp_stats_map SEC(".maps");

SEC("xdp")
int sentinel_xdp_guard_prog(struct xdp_md *ctx) {
    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;

    __u32 key = 0;
    struct xdp_counters *cnt = bpf_map_lookup_elem(&xdp_stats_map, &key);
    if (cnt) {
        cnt->rx_packets += 1;
    }

    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end) {
        return XDP_PASS;
    }
    if (eth->h_proto != bpf_htons(ETH_P_IP)) {
        return XDP_PASS;
    }

    struct iphdr *ip = (void *)(eth + 1);
    if ((void *)(ip + 1) > data_end) {
        return XDP_DROP;
    }
    if (ip->ihl < 5) {
        if (cnt) cnt->dropped_packets += 1;
        return XDP_DROP;
    }

    __u32 src_ip = ip->saddr;
    const __u32 src_host = bpf_ntohl(src_ip);
    if ((src_host & 0xFF000000U) != 0x7F000000U) {
        __u64 *hit = bpf_map_lookup_elem(&blocked_ipv4_map, &src_ip);
        if (hit) {
            __sync_fetch_and_add(hit, 1);
            if (cnt) cnt->dropped_packets += 1;
            return XDP_DROP;
        }
    }

    void *l4 = (void *)ip + (ip->ihl * 4);
    if (ip->protocol == IPPROTO_TCP) {
        struct tcphdr *tcp = l4;
        if ((void *)(tcp + 1) <= data_end) {
            __u16 dport = bpf_ntohs(tcp->dest);
            if (dport == 502 || dport == 5020 || dport == 2404 || dport == 102) {
                if (cnt) cnt->ot_port_packets += 1;
            }
        }
    } else if (ip->protocol == IPPROTO_UDP) {
        struct udphdr *udp = l4;
        if ((void *)(udp + 1) <= data_end) {
            __u16 dport = bpf_ntohs(udp->dest);
            if (dport == 2152) {
                if (cnt) cnt->gtpu_packets += 1;
            } else if (dport == 5055) {
                if (cnt) cnt->ot_port_packets += 1;
            }
        }
    }

    return XDP_PASS;
}

char _license[] SEC("license") = "GPL";