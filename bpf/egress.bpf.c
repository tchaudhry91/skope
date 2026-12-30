// SPDX-License-Identifier: GPL-2.0
#include <asm-generic/errno-base.h>
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/in.h>
#include <linux/tcp.h>
#include <linux/udp.h>

char LICENSE[] SEC("license") = "GPL";

struct egress_key {
	__u64 cgroup_id;
	__u32 dst_ip_be;
	__u16 dst_port_be;
	__u16 pad;

} __attribute__((packed));

_Static_assert(sizeof(struct egress_key) == 16,
			   "egress key must be exactly 16 bytes");

struct egress_val {
	__u64 bytes;
};

_Static_assert(sizeof(struct egress_val) == 8,
			   "egress val must be exactly 8 bytes");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4096);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, struct egress_key);
	__type(value, struct egress_val);
} egress_map SEC(".maps");

struct cidr_key {
	__u32 prefix_len;
	__u32 ip_be;
};

_Static_assert(sizeof(struct cidr_key) == 8,
			   "cidr_key must be exactly 8 bytes");

struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(max_entries, 1024);
	__type(key, struct cidr_key);
	__type(value, __u8);
} ignore_cidrs_map SEC(".maps");

SEC("cgroup_skb/egress")
int egress(struct __sk_buff *skb) {
	struct egress_key key;
	struct cidr_key ckey;

	if (skb->protocol != bpf_htons(ETH_P_IP)) {
		return 1; // return incase not ipv4 for now.
	}

	void *data = (void *)(long)skb->data;
	void *data_end = (void *)(long)skb->data_end;

	struct iphdr *iph = data;
	if ((void *)(iph + 1) > data_end) {
		return 1;
	}

	ckey.ip_be = iph->daddr;
	ckey.prefix_len = 32;
	// Check Ignore List
	if (bpf_map_lookup_elem(&ignore_cidrs_map, &ckey) != NULL) {
		return 1;
	}

	// Read L4 Header
	if (iph->ihl < 5) {
		return 1; // malformed packet
	}
	__u32 iph_len = (iph->ihl * 4);

	void *l4 = (__u8 *)data + iph_len;

	__u16 dest_port_be = 0;

	// Non-initial IPv4 fragments carry no L4 header; keep port 0 rather than
	// reading payload bytes as a destination port.
	if ((iph->frag_off & bpf_htons(0x1fff)) == 0) {
		switch (iph->protocol) {
		case IPPROTO_TCP: {
			struct tcphdr *tcph = l4;
			if ((void *)(tcph + 1) <= data_end) {
				dest_port_be = tcph->dest;
			}
			break;
		}
		case IPPROTO_UDP: {
			struct udphdr *udph = l4;
			if ((void *)(udph + 1) <= data_end) {
				dest_port_be = udph->dest;
			}
			break;
		}
		default:
			break;
		}
	}

	__u64 len = skb->len;
	if (len == 0) {
		return 1;
	}

	key.cgroup_id = bpf_skb_cgroup_id(skb);
	key.dst_ip_be = iph->daddr;
	key.dst_port_be = dest_port_be;
	key.pad = 0;

	struct egress_val *val = bpf_map_lookup_elem(&egress_map, &key);
	if (val == NULL) {
		int ret = bpf_map_update_elem(&egress_map, &key, &len, BPF_NOEXIST);
		if (ret == -EEXIST) {
			// Race reached, re-fetch
			val = bpf_map_lookup_elem(&egress_map, &key);
			if (val == NULL) {
				// Move on and ignore this packet
				return 1;
			} else {
				__sync_fetch_and_add(&val->bytes, len);
				return 1;
			}
		}
		// Ignore other errors for now
		return 1;
	}
	__sync_fetch_and_add(&val->bytes, len);

	return 1;
}
