#include <uapi/linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/in.h>
#include <linux/tcp.h>
#include <linux/udp.h>

#define MAX_RULES 32
#define ETH_P_8021Q_H 0x8100
#define ETH_P_8021AD_H 0x88A8

struct vlan_hdr {
    __be16 tci;
    __be16 encap_proto;
};

struct lpm_key_v4 {
    __u32 prefixlen;
    __u32 addr;
};

struct xdp_rule {
    __u8  active;
    __u8  proto;
    __u16 sport;
    __u16 dport;
    __u8  tcp_mask;
    __u8  tcp_val;
    __u16 len_min;
    __u16 len_max;
    __u64 hits;
};

struct xdp_stats {
    __u64 passed_pkts;
    __u64 dropped_pkts;
    __u64 dropped_bytes;
    __u64 rule_drops;
};

struct ip_rate {
    __u64 window_ns;
    __u64 pkts;
};

BPF_LPM_TRIE(whitelist_map, struct lpm_key_v4, u8, 2000);
BPF_TABLE("lru_hash", u32, u64, blacklist_map, 500000);
BPF_TABLE("lru_hash", u32, struct ip_rate, rate_map, 65536);
BPF_ARRAY(cfg_map, u64, 1);
BPF_ARRAY(rule_map, struct xdp_rule, MAX_RULES);
BPF_PERCPU_ARRAY(stats_map, struct xdp_stats, 1);

static __always_inline void count_pass(void) {
    u32 idx = 0;
    struct xdp_stats *st = stats_map.lookup(&idx);
    if (st) {
        st->passed_pkts += 1;
    }
}

static __always_inline void count_drop(u64 bytes, int by_rule) {
    u32 idx = 0;
    struct xdp_stats *st = stats_map.lookup(&idx);
    if (st) {
        st->dropped_pkts += 1;
        st->dropped_bytes += bytes;
        if (by_rule) {
            st->rule_drops += 1;
        }
    }
}

int xdp(struct xdp_md *ctx) {
    void *data_end = (void *)(long)ctx->data_end;
    void *data     = (void *)(long)ctx->data;
    u64 pkt_len    = (u64)(data_end - data);

    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end) {
        count_pass();
        return XDP_PASS;
    }

    __u16 h_proto = bpf_ntohs(eth->h_proto);
    void *nh = (void *)(eth + 1);

    #pragma unroll
    for (int v = 0; v < 2; v++) {
        if (h_proto == ETH_P_8021Q_H || h_proto == ETH_P_8021AD_H) {
            struct vlan_hdr *vh = nh;
            if ((void *)(vh + 1) > data_end) {
                count_pass();
                return XDP_PASS;
            }
            h_proto = bpf_ntohs(vh->encap_proto);
            nh = (void *)(vh + 1);
        }
    }

    if (h_proto != ETH_P_IP) {
        count_pass();
        return XDP_PASS;
    }

    struct iphdr *ip = nh;
    if ((void *)(ip + 1) > data_end) {
        count_pass();
        return XDP_PASS;
    }

    __u32 ihl = (__u32)ip->ihl * 4;
    if (ihl < sizeof(struct iphdr) || (void *)ip + ihl > data_end) {
        count_pass();
        return XDP_PASS;
    }

    u32 src_ip = ip->saddr;

    struct lpm_key_v4 wl_key = {};
    wl_key.prefixlen = 32;
    wl_key.addr      = src_ip;
    if (whitelist_map.lookup(&wl_key) != NULL) {
        count_pass();
        return XDP_PASS;
    }

    if (blacklist_map.lookup(&src_ip) != NULL) {
        count_drop(pkt_len, 0);
        return XDP_DROP;
    }

    // Optional per-IP emergency rate guard (eliminates 1s NFStream warm-up blind spot)
    u32 cfg_idx = 0;
    u64 *pps_cap = cfg_map.lookup(&cfg_idx);
    if (pps_cap && *pps_cap > 0) {
        u64 now_ns = bpf_ktime_get_ns();
        struct ip_rate *rt = rate_map.lookup(&src_ip);
        if (!rt) {
            struct ip_rate init = { .window_ns = now_ns, .pkts = 1 };
            rate_map.update(&src_ip, &init);
        } else if (now_ns - rt->window_ns > 1000000000ULL) {
            rt->window_ns = now_ns;
            rt->pkts = 1;
        } else {
            __sync_fetch_and_add(&rt->pkts, 1);
            if (rt->pkts > *pps_cap) {
                count_drop(pkt_len, 0);
                return XDP_DROP;
            }
        }
    }

    __u8 proto = ip->protocol;
    __u16 sport = 0;
    __u16 dport = 0;
    __u8 tcp_flags = 0;
    void *l4 = (void *)ip + ihl;

    if (proto == IPPROTO_TCP) {
        struct tcphdr *tcp = l4;
        if ((void *)(tcp + 1) <= data_end) {
            sport = bpf_ntohs(tcp->source);
            dport = bpf_ntohs(tcp->dest);
            tcp_flags = ((__u8 *)tcp)[13] & 0x3F;
        }
    } else if (proto == IPPROTO_UDP) {
        struct udphdr *udp = l4;
        if ((void *)(udp + 1) <= data_end) {
            sport = bpf_ntohs(udp->source);
            dport = bpf_ntohs(udp->dest);
        }
    }

    #pragma unroll
    for (int i = 0; i < MAX_RULES; i++) {
        u32 idx = i;
        struct xdp_rule *r = rule_map.lookup(&idx);
        if (!r || !r->active)
            continue;
        if (r->proto != 0 && r->proto != proto)
            continue;
        if (r->sport != 0 && r->sport != sport)
            continue;
        if (r->dport != 0 && r->dport != dport)
            continue;
        if (r->tcp_mask != 0 && ((tcp_flags & r->tcp_mask) != r->tcp_val))
            continue;
        if (r->len_min != 0 && pkt_len < r->len_min)
            continue;
        if (r->len_max != 0 && pkt_len > r->len_max)
            continue;

        __sync_fetch_and_add(&r->hits, 1);
        count_drop(pkt_len, 1);
        return XDP_DROP;
    }

    count_pass();
    return XDP_PASS;
}
