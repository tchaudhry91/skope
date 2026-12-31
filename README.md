# skope

[![CI & Container Image](https://github.com/tchaudhry91/skope/actions/workflows/ci.yml/badge.svg)](https://github.com/tchaudhry91/skope/actions/workflows/ci.yml)

```text
    |_|_|
    \ o /   skoped
     | |    eBPF monitors
    /___\
```

**`skope`** (`skoped`) is a boutique, single-binary eBPF telemetry daemon for Kubernetes nodes — built to feed pod-attributed network signals into a SIEM, security log store, or OpenTelemetry pipeline while staying radically lean.

## What it's built for

`skoped` is designed as a lightweight node-level sensor that feeds downstream **SIEMs, security analytics, and observability pipelines** (via OpenTelemetry OTLP/HTTP or `stdout` NDJSON):

- **Security & exfiltration visibility:** answer *"which pod talked to this external IP, when, and how many bytes left?"* — giving SIEM detections and incident response durable `k8s.pod.uid` attribution without deploying a heavy runtime security suite.
- **Cloud-agnostic egress telemetry:** one identical DaemonSet across AWS, GCP, and Azure, with real pod identity (including `hostNetwork` pods) that VPC/NAT flow logs cannot provide.
- **Outbound volume & cost attribution:** spot workloads driving unexpected internet or NAT gateway traffic in near real time.

## Why `skope` exists

Full-featured eBPF platforms (Hubble, Tetragon, Falco, commercial node agents) are great general-purpose systems, but you pay for that generality on every node: hundreds of megabytes of RAM, CRDs, gRPC control planes, Kubernetes API watches, and policy engines.

`skope` takes the opposite trade-off — **opinionated and lean over generic and sprawling**:

- **Pluggable, additive monitors — strict budget:** `skoped` is a small host runtime that owns the collection window, cgroup v2 identity resolution, and emission pipeline (`stdout` NDJSON or chunked OTLP/HTTP JSON). Monitors plug in additively (each owns its own BPF object, maps, and config block) and are held to the same low-memory, zero-bloat discipline.
- **No runtime bloat:** eBPF probes in C (no CO-RE / `vmlinux.h` coupling), userspace in Zig (no GC, static `musl` binary, `FROM scratch` container), zero Kubernetes API calls, zero background pod watchers.
- **Read-only, always:** purely observational — no packet dropping, no policy enforcement.

### Monitors

| monitor | status | what it observes |
|---|---|---|
| `egress` | **implemented (v0)** | Per-pod IPv4 internet egress volume (`destination.ip`, `destination.port`, `source.bytes`) via `cgroup_skb/egress` |
| `dns` | planned (v1) | Passive DNS answers (`qname → answer_ip`) for query-time hostname correlation |

---

## How it works

```text
  kernel (root cgroup v2: /sys/fs/cgroup)
  ┌──────────────────────────────────────────────────────────┐
  │  cgroup_skb/egress (attached once at root cgroup)        │
  │    ├─ ignore_cidrs_map (LPM trie: RFC1918/private/etc.)  │
  │    └─ egress_map (HASH, NO_PREALLOC, cap 4,096 keys)     │
  │         key = (cgroup_id, dst_ip, dst_port)              │
  │         val = bytes (u64 atomic add, IPv4 L3 skb->len)   │
  └──────────────────────────┬───────────────────────────────┘
                             │ wake once per window (default 60s)
                             ▼
  userspace (skoped — static Zig + musl binary)
  ┌──────────────────────────────────────────────────────────┐
  │  1. Scan /sys/fs/cgroup (inode → k8s.pod.uid / host)     │
  │  2. Drain & reset monitor maps (no cross-window state)   │
  │  3. Emit → stdout NDJSON or chunked 64 KiB OTLP/HTTP     │
  └──────────────────────────────────────────────────────────┘
```

- **Root-cgroup attach:** one attachment covers every pod on the node, including newly created pods and `hostNetwork: true` pods (network namespace changes, cgroup does not).
- **In-kernel filtering:** private/intra-cluster CIDRs are excluded in an LPM trie *before* touching `egress_map`, so cluster-internal traffic never pollutes the map.
- **Bounded memory by construction:** `egress_map` uses `BPF_F_NO_PREALLOC` (memory charged only for active keys) capped at `4,096` entries; userspace drains into a `96 KiB` arena buffer and streams OTLP payloads in `64 KiB` chunks with a `5s` timeout and per-window circuit breaker.

---

## Measured footprint

Measured on the production static `musl` `FROM scratch` binary (`ReleaseSafe`, `x86_64`, Linux `7.3.11`, `mode=otlp`, `window=2s`), including **both userspace and kernel BPF map memory** billed to `skoped`'s cgroup v2 (`memory.current` / `memory.peak`):

| metric | idle | saturated (`4,096` active destinations) |
|---|---:|---:|
| Container image (`FROM scratch`) | `2.25 MiB` | `2.25 MiB` |
| **`cg.cur`** (userspace + kernel BPF) | **`1.04 MiB`** | **`1.52 MiB`** |
| **`cg.peak`** (K8s OOM ceiling) | **`1.19 MiB`** | **`2.00 MiB`** |
| `VmRSS` / `VmHWM` | `1.67 MiB` | `1.95 MiB` |
| `RssAnon` (heap + stacks) | `236 KiB` | `520 KiB` |
| Kernel `egress_map` (`bytes_memlock`) | `65 KiB` | `385 KiB` |
| Userspace CPU per flush | `~0 ms` | `~20 ms` (31 × 64 KiB OTLP POSTs) |
| Kernel BPF cost (`bpf_stats_enabled=1`) | — | **`78–135 ns/pkt`** (`411 B` JIT) |

*(Note: on hosts with Transparent Huge Pages set to `always`, Linux's `khugepaged` may promote an idle Zig worker thread stack into a `2 MiB` huge page, bringing `cg.peak` to `~4 MiB`; on `madvise` Kubernetes nodes it stays at `~2.0 MiB`.)*

### Reproduce these numbers yourself

The benchmark harness runs 100% on loopback (`127.0.0.2`, zero packets leave the host), isolates `skoped` in a transient cgroup v2, validates OTLP JSON chunks, and measures OFF-vs-ON datapath overhead:

```bash
zig build -Doptimize=ReleaseSafe
sudo python3 debug_helpers/mem_bench.py --window 2 --save /tmp/skope-baseline.json

# After a change, diff against your baseline:
sudo python3 debug_helpers/mem_bench.py --window 2 --compare /tmp/skope-baseline.json
```

---

## Build & run

Requires Zig `0.17.1`, `libbpf`, and a Linux kernel with cgroup v2 (`/sys/fs/cgroup` mounted as `cgroup2fs`).

```bash
# Local build & unit tests
zig build test
zig build -Doptimize=ReleaseSafe

# Static musl FROM scratch container image (~2.3 MB)
docker build -t skope:dev .

# Or pull a pre-built multi-arch (linux/amd64, linux/arm64) image from GHCR
docker pull ghcr.io/tchaudhry91/skope:main
```

### CLI usage

```bash
# Stream NDJSON to stdout (configless defaults: 60s window, RFC1918/private ignored)
sudo ./zig-out/bin/skoped | jq .

# With explicit config and OTLP/HTTP JSON sink
sudo ./zig-out/bin/skoped \
  --config skope.example.json \
  --otlp-endpoint http://127.0.0.1:4318/v1/logs
```

Sample `stdout` record:

```json
{"ts":1767010800,"scope":"egress","k8s.pod.uid":"12345678-1234-5678-9abc-def012345678","network.direction":"egress","window_seconds":60,"destination.ip":"1.1.1.1","destination.port":443,"source.bytes":12800}
```

### Configuration

Configuration is flat JSON ([skope.example.json](skope.example.json)). Unknown fields or invalid CIDRs fail startup loudly rather than silently misfiltering traffic.

```json
{
  "window_seconds": 60,
  "egress": {
    "enabled": true,
    "ignore_private": true,
    "ignore_cidrs": []
  }
}
```

### Kubernetes DaemonSet requirements

DaemonSet manifests are intentionally kept outside this repository. At runtime, `skoped` only requires:
- cgroup v2 nodes (`stat -fc %T /sys/fs/cgroup` → `cgroup2fs`)
- `privileged: true` (for `CAP_BPF` / `CAP_NET_ADMIN` cgroup attach)
- `hostNetwork: true` (to reach a host-local OTel collector on `127.0.0.1:4318`)
- Read-only `hostPath` mount of `/sys/fs/cgroup` at `/sys/fs/cgroup`

---

## Deliberate non-goals & operational notes

- **Never blocks or drops traffic:** `cgroup_skb/egress` sits in the packet filter path, so every code path in [bpf/egress.bpf.c](bpf/egress.bpf.c) unconditionally returns `1` (pass). Enforcement is permanently out of scope.
- **Clean lifecycle without pinning:** `skoped` pins nothing under `/sys/fs/bpf`. Its unpinned `bpf_link` detaches and its maps free automatically when the process exits (even on `SIGKILL`).
- **Approximate volume, not billing-grade accounting:** drain-and-reset races slightly with in-flight packets at window boundaries, restarts lose at most the current window, and `egress_map` caps at `4,096` active `(container, dst_ip, dst_port)` keys per window.
- **Identity without API calls:** emits durable `k8s.pod.uid` (and `host.cgroup` for non-pod host processes). Pod names, namespaces, labels, and org-specific attribution belong downstream in your collector or query layer.
- **Current scope (v0):** IPv4 TCP/UDP egress. Additional monitors (DNS correlation, IPv6) will plug into the same monitor seam without changing the core runtime.

---

## License

- Userspace code, tooling, and documentation: **MIT** ([LICENSE](LICENSE))
- eBPF kernel programs under `bpf/`: **GPL-2.0** ([bpf/LICENSE](bpf/LICENSE))
