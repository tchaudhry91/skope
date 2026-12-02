#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

SEC("tracepoint/sock/inet_sock_set_state")
int capture_connect(void *ctx) { return 0; }

char LICENSE[] SEC("license") = "GPL";
