#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

char LICENSE[] SEC("license") = "GPL";

struct egress_key {
	__u64 cgroup_id;
	__u32 dst_ip_be;
	__u16 dst_port_be;
	__u16 pad;

} __attribute__((packed));

_Static_assert(sizeof(struct egress_key) == 16, "egress key must be exactly 16 bytes");

struct egress_val {
	__u64 bytes;
};

_Static_assert(sizeof(struct egress_val) == 8, "egress val must be exactly 8 bytes");

