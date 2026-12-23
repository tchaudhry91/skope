#include <asm-generic/errno-base.h>
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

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
	__uint(max_entries, 16384);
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
	ckey.ip_be = skb->remote_ip4;
	ckey.prefix_len = 32;
	// Check Ignore List
	if (bpf_map_lookup_elem(&ignore_cidrs_map, &ckey) != NULL) {
		return 1;
	}

	__u64 len = skb->len;
	if (len == 0) {
		return 1;
	}

	key.cgroup_id = bpf_skb_cgroup_id(skb);
	key.dst_ip_be = skb->remote_ip4;
	key.dst_port_be = skb->remote_port >> 16;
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
