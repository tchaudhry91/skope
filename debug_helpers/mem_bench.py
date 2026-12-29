#!/usr/bin/env python3
"""Reproducible memory, CPU, and datapath overhead benchmark for skoped.

Measures (all 100% on loopback 127.0.0.2, zero packets leave the host):
  1. Memory breakdown per stage (idle -> 1k -> 5k -> 16,384 -> idle_after):
     - /proc/<pid>/status & smaps_rollup: VmRSS, VmHWM, RssAnon, RssFile, PSS
     - Cgroup v2 memory.current / memory.peak (userspace + kernel BPF combined)
     - Kernel BPF egress_map bytes_memlock (pre-drain & post-drain)
     - Top anonymous VMAs at idle_after from /proc/<pid>/smaps
  2. CPU cost:
     - Userspace CPU ms per window (/proc/<pid>/stat utime + stime)
     - Kernel BPF ns/pkt via kernel.bpf_stats_enabled=1 (restored on exit)
  3. Datapath overhead (skoped OFF vs ON):
     - UDP 16k-key spray latency (us/pkt) & rate
     - UDP 50k hot-flow single-key latency (us/pkt) & rate
     - TCP bulk loopback throughput (Gbps)

Requires root (CAP_BPF + CAP_NET_ADMIN).

Examples:
    zig build -Doptimize=ReleaseSafe
    sudo python3 debug_helpers/mem_bench.py --save /tmp/skope-baseline.json
    # ... optimize & rebuild ...
    sudo python3 debug_helpers/mem_bench.py --compare /tmp/skope-baseline.json
    sudo python3 debug_helpers/mem_bench.py --mode stdout --no-datapath
"""

from __future__ import annotations

import argparse
import http.server
import json
import os
import queue
import re
import shutil
import signal
import socket
import statistics
import subprocess
import sys
import tempfile
import threading
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

# Ignore all private/LAN/link-local ranges + 127.0.0.1 (our local OTLP mock)
# while allowing 127.0.0.2 (our loopback spray/TCP target) so zero benchmark
# packets ever leave the machine.
BENCH_IGNORE_CIDRS = [
    "127.0.0.1/32",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "100.64.0.0/10",
    "169.254.0.0/16",
    "224.0.0.0/4",
    "240.0.0.0/4",
    "0.0.0.0/8",
]

WINDOW_RE = re.compile(r"window flushed:\s+egress=(\d+)\s+cgroups=(\d+)")
VMA_HDR_RE = re.compile(
    r"^([0-9a-f]+-[0-9a-f]+)\s+([rwxps-]{4})\s+[0-9a-f]+\s+[0-9a-f]+:[0-9a-f]+\s+\d+(?:\s+(.*))?$"
)
BPF_STATS_SYSCTL = Path("/proc/sys/kernel/bpf_stats_enabled")
CLK_TCK = os.sysconf("SC_CLK_TCK")


# ---------------------------------------------------------------------------
# Formatting helpers
# ---------------------------------------------------------------------------


def fmt_bytes(n: int | None) -> str:
    if n is None:
        return "n/a"
    sign = "-" if n < 0 else ""
    v = abs(n)
    if v >= 1024 * 1024:
        return f"{sign}{v / (1024 * 1024):.2f} MiB"
    if v >= 1024:
        return f"{sign}{v / 1024:.1f} KiB"
    return f"{sign}{v} B"


def fmt_opt_float(v: float | None, fmt: str = ".1f", suffix: str = "") -> str:
    if v is None:
        return "n/a"
    return f"{v:{fmt}}{suffix}"


def fmt_delta_bytes(cur: int | None, base: int | None) -> str:
    if cur is None or base is None:
        return "n/a"
    diff = cur - base
    prefix = "+" if diff > 0 else ""
    pct = (diff / base * 100.0) if base else 0.0
    return f"{prefix}{fmt_bytes(diff)} ({prefix}{pct:.1f}%)"


def fmt_pct_diff(on_val: float | None, off_val: float | None) -> str:
    if on_val is None or off_val is None or off_val == 0:
        return "n/a"
    pct = (on_val - off_val) / off_val * 100.0
    return f"{pct:+.1f}%"


# ---------------------------------------------------------------------------
# Local OTLP/HTTP mock receiver & stdout counter
# ---------------------------------------------------------------------------


@dataclass
class WindowSinkStats:
    posts: int = 0
    total_body_bytes: int = 0
    max_body_bytes: int = 0
    records: int = 0
    invalid_json: int = 0


class OtlpMockServer:
    """Minimal HTTP/1.1 OTLP/JSON receiver that validates payloads & counts chunks."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._stats = WindowSinkStats()
        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                pass

            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length", "0"))
                body = self.rfile.read(length) if length > 0 else b""
                rec_count = 0
                bad_json = False
                try:
                    doc = json.loads(body)
                    for rl in doc.get("resourceLogs", ()):
                        for sl in rl.get("scopeLogs", ()):
                            rec_count += len(sl.get("logRecords", ()))
                except Exception:
                    bad_json = True

                with outer._lock:
                    outer._stats.posts += 1
                    outer._stats.total_body_bytes += len(body)
                    if len(body) > outer._stats.max_body_bytes:
                        outer._stats.max_body_bytes = len(body)
                    outer._stats.records += rec_count
                    if bad_json:
                        outer._stats.invalid_json += 1

                resp = b"{}"
                self.send_response(400 if bad_json else 200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(resp)))
                self.end_headers()
                self.wfile.write(resp)

        self._server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self._server.daemon_threads = True
        self.port: int = self._server.server_address[1]
        self.url = f"http://127.0.0.1:{self.port}/v1/logs"
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self._server.shutdown()
        self._server.server_close()

    def take_window_stats(self) -> WindowSinkStats:
        with self._lock:
            s = self._stats
            self._stats = WindowSinkStats()
            return s


class StdoutSinkReader:
    """Drains skoped stdout NDJSON lines in a background thread and counts records."""

    def __init__(self, stream: Any) -> None:
        self._stream = stream
        self._lock = threading.Lock()
        self._stats = WindowSinkStats()
        self._thread = threading.Thread(target=self._run, daemon=True)

    def start(self) -> None:
        self._thread.start()

    def _run(self) -> None:
        for raw in self._stream:
            n = len(raw)
            bad = False
            try:
                json.loads(raw)
            except Exception:
                bad = True
            with self._lock:
                self._stats.posts += 1
                self._stats.total_body_bytes += n
                if n > self._stats.max_body_bytes:
                    self._stats.max_body_bytes = n
                self._stats.records += 1
                if bad:
                    self._stats.invalid_json += 1

    def take_window_stats(self) -> WindowSinkStats:
        with self._lock:
            s = self._stats
            self._stats = WindowSinkStats()
            return s


# ---------------------------------------------------------------------------
# Linux /proc, cgroup v2, and bpftool readers
# ---------------------------------------------------------------------------


def read_proc_status_bytes(pid: int) -> dict[str, int]:
    """Read key memory fields (in bytes) from /proc/<pid>/status."""
    wanted = ("VmHWM", "VmRSS", "RssAnon", "RssFile", "RssShmem", "VmData", "VmStk")
    out: dict[str, int] = {}
    with open(f"/proc/{pid}/status", "r", encoding="utf-8") as f:
        for line in f:
            for key in wanted:
                if line.startswith(key + ":"):
                    parts = line.split()
                    if len(parts) >= 2:
                        out[key] = int(parts[1]) * 1024
                    break
    return out


def read_proc_cpu_ms(pid: int) -> float | None:
    """Read total userspace + kernel CPU time (utime + stime) in ms from /proc/<pid>/stat."""
    try:
        raw = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8")
        rparen = raw.rfind(")")
        if rparen < 0:
            return None
        fields = raw[rparen + 2 :].split()
        # fields[0] is state (field 3); utime is field 14 (idx 11), stime is field 15 (idx 12).
        utime = int(fields[11])
        stime = int(fields[12])
        return (utime + stime) * 1000.0 / CLK_TCK
    except (OSError, IndexError, ValueError):
        return None


def read_smaps_rollup_bytes(pid: int) -> dict[str, int]:
    """Read PSS & Private_Dirty (in bytes) from /proc/<pid>/smaps_rollup."""
    wanted = ("Pss", "Pss_Anon", "Pss_File", "Private_Dirty", "Private_Clean")
    out: dict[str, int] = {}
    try:
        with open(f"/proc/{pid}/smaps_rollup", "r", encoding="utf-8") as f:
            for line in f:
                for key in wanted:
                    if line.startswith(key + ":"):
                        parts = line.split()
                        if len(parts) >= 2:
                            out[key] = int(parts[1]) * 1024
                        break
    except OSError:
        pass
    return out


def read_top_anon_vmas(pid: int, limit: int = 5) -> list[dict[str, Any]]:
    """Parse /proc/<pid>/smaps and return the largest anonymous VMAs by Anonymous RSS."""
    vmas: list[dict[str, Any]] = []
    cur: dict[str, Any] | None = None
    try:
        with open(f"/proc/{pid}/smaps", "r", encoding="utf-8") as f:
            for line in f:
                m = VMA_HDR_RE.match(line)
                if m:
                    if cur is not None:
                        vmas.append(cur)
                    name = (m.group(3) or "").strip() or "[anon]"
                    cur = {
                        "addr": m.group(1),
                        "perms": m.group(2),
                        "name": name,
                        "size_bytes": 0,
                        "rss_bytes": 0,
                        "anon_bytes": 0,
                        "private_dirty_bytes": 0,
                    }
                elif cur is not None:
                    if line.startswith("Size:"):
                        cur["size_bytes"] = int(line.split()[1]) * 1024
                    elif line.startswith("Rss:"):
                        cur["rss_bytes"] = int(line.split()[1]) * 1024
                    elif line.startswith("Anonymous:"):
                        cur["anon_bytes"] = int(line.split()[1]) * 1024
                    elif line.startswith("Private_Dirty:"):
                        cur["private_dirty_bytes"] = int(line.split()[1]) * 1024
        if cur is not None:
            vmas.append(cur)
    except OSError:
        return []

    anon = [
        v
        for v in vmas
        if (v["name"] in ("[anon]", "[heap]", "[stack]") or v["anon_bytes"] > 0)
        and v["rss_bytes"] > 0
    ]
    anon.sort(key=lambda v: (v["anon_bytes"], v["rss_bytes"]), reverse=True)
    return anon[:limit]


def read_cgroup_mem(cg_dir: Path | None) -> dict[str, int]:
    """Read memory.current, memory.peak, and selected memory.stat fields."""
    if cg_dir is None or not (cg_dir / "memory.current").exists():
        return {}
    out: dict[str, int] = {}
    for fname, key in (("memory.current", "current"), ("memory.peak", "peak")):
        try:
            out[key] = int((cg_dir / fname).read_text().strip())
        except (OSError, ValueError):
            pass
    try:
        for line in (cg_dir / "memory.stat").read_text().splitlines():
            parts = line.split()
            if len(parts) == 2 and parts[0] in ("anon", "file", "kernel", "slab", "sock"):
                out[parts[0]] = int(parts[1])
    except (OSError, ValueError):
        pass
    return out


def read_bpf_map_memlock(pid: int) -> dict[str, int]:
    """Query bpftool for egress_map and ignore_cidrs_map bytes_memlock."""
    if shutil.which("bpftool") is None:
        return {}
    try:
        raw = subprocess.check_output(
            ["bpftool", "-j", "map", "show"],
            stderr=subprocess.DEVNULL,
            text=True,
            timeout=5,
        )
        maps = json.loads(raw)
    except Exception:
        return {}

    result: dict[str, int] = {}
    for match_pid in (True, False):
        for m in maps:
            name = m.get("name")
            if name not in ("egress_map", "ignore_cidrs_map") or name in result:
                continue
            pids = [p.get("pid") for p in m.get("pids", ())]
            if match_pid and pid not in pids:
                continue
            if "bytes_memlock" in m:
                result[name] = int(m["bytes_memlock"])
    return result


def read_bpf_prog_stats(pid: int) -> dict[str, int]:
    """Query bpftool for the attached `egress` program's run_time_ns, run_cnt, and JIT size."""
    if shutil.which("bpftool") is None:
        return {}
    try:
        raw = subprocess.check_output(
            ["bpftool", "-j", "prog", "show"],
            stderr=subprocess.DEVNULL,
            text=True,
            timeout=5,
        )
        progs = json.loads(raw)
    except Exception:
        return {}

    for match_pid in (True, False):
        for p in progs:
            if p.get("name") != "egress":
                continue
            pids = [x.get("pid") for x in p.get("pids", ())]
            if match_pid and pid not in pids:
                continue
            out: dict[str, int] = {}
            for k in ("run_time_ns", "run_cnt", "bytes_jited", "bytes_xlated"):
                if k in p:
                    out[k] = int(p[k])
            return out
    return {}


def bpf_ns_per_pkt(before: dict[str, int], after: dict[str, int]) -> float | None:
    if not before or not after:
        return None
    d_cnt = after.get("run_cnt", 0) - before.get("run_cnt", 0)
    d_ns = after.get("run_time_ns", 0) - before.get("run_time_ns", 0)
    if d_cnt <= 0 or d_ns < 0:
        return None
    return d_ns / d_cnt


# ---------------------------------------------------------------------------
# Traffic generators (100% loopback 127.0.0.2)
# ---------------------------------------------------------------------------


def spray_udp_distinct(count: int) -> float:
    """Send `count` UDP datagrams to distinct (127.0.0.x, port) pairs. Returns elapsed seconds."""
    if count <= 0:
        return 0.0
    t0 = time.monotonic()
    payload = b"skope-mem-bench"
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        for i in range(count):
            octet = 2 + (i // 50000)
            port = 10000 + (i % 50000)
            sock.sendto(payload, (f"127.0.0.{octet}", port))
    return time.monotonic() - t0


def spray_udp_hot(count: int) -> float:
    """Send `count` UDP datagrams to a single loopback destination (steady-state single key).

    Binds a local sink socket on 127.0.0.2:0 so Linux does not generate ICMP Port
    Unreachable errors on the connected UDP socket.
    """
    if count <= 0:
        return 0.0
    payload = b"skope-hot-bench"
    with (
        socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sink,
        socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock,
    ):
        sink.bind(("127.0.0.2", 0))
        port = sink.getsockname()[1]
        sock.connect(("127.0.0.2", port))
        send = sock.send
        t0 = time.monotonic()
        for _ in range(count):
            send(payload)
        return time.monotonic() - t0


def run_tcp_bulk(total_mb: int) -> tuple[float, float]:
    """Stream `total_mb` MiB over loopback TCP (127.0.0.2). Returns (elapsed_s, gbps)."""
    total_bytes = total_mb * 1024 * 1024
    chunk = b"\x5a" * (256 * 1024)
    done = threading.Event()
    srv_err: list[BaseException] = []

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.2", 0))
    srv.listen(1)
    port = srv.getsockname()[1]

    def drain_server() -> None:
        buf = bytearray(256 * 1024)
        try:
            conn, _ = srv.accept()
            with conn:
                while conn.recv_into(buf) > 0:
                    pass
        except BaseException as exc:  # noqa: BLE001
            srv_err.append(exc)
        finally:
            srv.close()
            done.set()

    t = threading.Thread(target=drain_server, daemon=True)
    t.start()

    t0 = time.monotonic()
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as cli:
        cli.connect(("127.0.0.2", port))
        remaining = total_bytes
        mv = memoryview(chunk)
        while remaining > 0:
            n = min(remaining, len(chunk))
            cli.sendall(mv[:n])
            remaining -= n
    done.wait(timeout=30)
    elapsed = time.monotonic() - t0
    if srv_err:
        raise srv_err[0]
    gbps = (total_bytes * 8.0) / elapsed / 1e9
    return elapsed, gbps


def run_datapath_suite(
    udp_distinct_n: int,
    udp_hot_n: int,
    tcp_mb: int,
    pid: int | None = None,
) -> dict[str, Any]:
    """Run UDP distinct spray, UDP hot-flow, and TCP bulk benchmarks.

    When `pid` is provided (skoped ON), also records BPF ns/pkt via bpf_stats_enabled.
    """
    # Short warmup to wake CPU frequency governor
    spray_udp_hot(2000)

    # 1. UDP distinct spray (median of 3 runs)
    p0 = read_bpf_prog_stats(pid) if pid else {}
    spray_times = [spray_udp_distinct(udp_distinct_n) for _ in range(3)]
    p1 = read_bpf_prog_stats(pid) if pid else {}
    spray_s = statistics.median(spray_times)

    # 2. UDP hot-flow single destination (median of 3 runs)
    h0 = read_bpf_prog_stats(pid) if pid else {}
    hot_times = [spray_udp_hot(udp_hot_n) for _ in range(3)]
    h1 = read_bpf_prog_stats(pid) if pid else {}
    hot_s = statistics.median(hot_times)

    out: dict[str, Any] = {
        "udp_distinct_n": udp_distinct_n,
        "udp_distinct_us_per_pkt": round((spray_s * 1e6) / udp_distinct_n, 3),
        "udp_distinct_kpps": round(udp_distinct_n / spray_s / 1e3, 1),
        "udp_distinct_bpf_ns": round(bpf_ns_per_pkt(p0, p1), 1)
        if bpf_ns_per_pkt(p0, p1) is not None
        else None,
        "udp_hot_n": udp_hot_n,
        "udp_hot_us_per_pkt": round((hot_s * 1e6) / udp_hot_n, 3),
        "udp_hot_kpps": round(udp_hot_n / hot_s / 1e3, 1),
        "udp_hot_bpf_ns": round(bpf_ns_per_pkt(h0, h1), 1)
        if bpf_ns_per_pkt(h0, h1) is not None
        else None,
    }

    # 3. TCP bulk loopback throughput
    if tcp_mb > 0:
        t0 = read_bpf_prog_stats(pid) if pid else {}
        elapsed_s, gbps = run_tcp_bulk(tcp_mb)
        t1 = read_bpf_prog_stats(pid) if pid else {}
        out.update(
            {
                "tcp_mb": tcp_mb,
                "tcp_elapsed_s": round(elapsed_s, 3),
                "tcp_gbps": round(gbps, 2),
                "tcp_bpf_ns": round(bpf_ns_per_pkt(t0, t1), 1)
                if bpf_ns_per_pkt(t0, t1) is not None
                else None,
            }
        )
    return out


# ---------------------------------------------------------------------------
# Benchmark runner
# ---------------------------------------------------------------------------


@dataclass
class StageResult:
    name: str
    sprayed: int
    egress_flushed: int
    cgroups: int
    spray_ms: float
    sink_posts: int
    sink_records: int
    sink_total_bytes: int
    sink_max_body_bytes: int
    sink_invalid_json: int
    cpu_ms: float | None = None
    bpf_ns_per_pkt: float | None = None
    vm_hwm: int | None = None
    vm_rss: int | None = None
    rss_anon: int | None = None
    rss_file: int | None = None
    pss: int | None = None
    private_dirty: int | None = None
    cg_current_predrain: int | None = None
    cg_current: int | None = None
    cg_peak: int | None = None
    cg_anon: int | None = None
    cg_kernel: int | None = None
    bpf_egress_predrain: int | None = None
    bpf_egress_postdrain: int | None = None
    bpf_ignore_memlock: int | None = None
    top_anon_vmas: list[dict[str, Any]] = field(default_factory=list)


def create_bench_cgroup() -> Path | None:
    """Create a transient cgroup v2 under /sys/fs/cgroup for skoped if possible."""
    root = Path("/sys/fs/cgroup")
    if not (root / "cgroup.procs").exists():
        return None
    cg = root / f"skope-mem-bench-{os.getpid()}"
    try:
        cg.mkdir(exist_ok=False)
        if not (cg / "memory.current").exists():
            cg.rmdir()
            return None
        return cg
    except OSError:
        return None


def wait_for_window(
    window_q: queue.Queue[tuple[int, int]],
    proc: subprocess.Popen[bytes],
    timeout_s: float,
) -> tuple[int, int]:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(f"skoped exited prematurely with code {proc.returncode}")
        try:
            return window_q.get(timeout=0.1)
        except queue.Empty:
            continue
    raise TimeoutError(f"timed out after {timeout_s:.1f}s waiting for skoped window flush")


def get_binary_version(bin_path: Path) -> str:
    try:
        out = subprocess.check_output([str(bin_path), "--version"], text=True, timeout=5)
        return out.strip()
    except Exception:
        return "unknown"


def run_benchmark(args: argparse.Namespace) -> dict[str, Any]:
    bin_path = Path(args.bin).resolve()
    if not bin_path.is_file():
        raise SystemExit(
            f"error: skoped binary not found at {bin_path}\n"
            f"hint: run `zig build -Doptimize=ReleaseSafe` first (or pass --bin PATH)"
        )

    if os.geteuid() != 0:
        raise SystemExit(
            "error: this benchmark attaches a real cgroup_skb/egress BPF program and must run as root.\n"
            f"run: sudo python3 {sys.argv[0]} {' '.join(sys.argv[1:])}"
        )

    stages = [int(x.strip()) for x in args.stages.split(",") if x.strip()]
    version = get_binary_version(bin_path)
    bin_size = bin_path.stat().st_size

    # Phase 0: Datapath baseline with skoped OFF
    datapath_off: dict[str, Any] | None = None
    datapath_on: dict[str, Any] | None = None
    if not args.no_datapath:
        distinct_n = max(stages) if stages else 16384
        datapath_off = run_datapath_suite(distinct_n, args.udp_hot, args.tcp_mb, pid=None)

    # Save & enable kernel.bpf_stats_enabled so we can measure real BPF ns/pkt
    orig_bpf_stats: str | None = None
    if BPF_STATS_SYSCTL.exists():
        try:
            orig_bpf_stats = BPF_STATS_SYSCTL.read_text().strip()
            if orig_bpf_stats != "1":
                BPF_STATS_SYSCTL.write_text("1\n")
        except OSError:
            orig_bpf_stats = None

    otlp_server: OtlpMockServer | None = None
    stdout_reader: StdoutSinkReader | None = None
    cg_dir: Path | None = None
    proc: subprocess.Popen[bytes] | None = None
    stderr_lines: list[str] = []

    with tempfile.NamedTemporaryFile("w", suffix=".json", prefix="skope-bench-", delete=False) as tf:
        cfg_path = Path(tf.name)
        json.dump(
            {
                "window_seconds": args.window,
                "egress": {
                    "enabled": True,
                    "ignore_private": False,
                    "ignore_cidrs": BENCH_IGNORE_CIDRS,
                },
            },
            tf,
        )

    try:
        if args.mode == "otlp":
            otlp_server = OtlpMockServer()
            otlp_server.start()

        cg_dir = create_bench_cgroup()

        cmd = [str(bin_path), "--config", str(cfg_path)]
        if otlp_server is not None:
            cmd += ["--otlp-endpoint", otlp_server.url]

        def preexec() -> None:
            if cg_dir is not None:
                (cg_dir / "cgroup.procs").write_text(f"{os.getpid()}\n")

        proc = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE if args.mode == "stdout" else subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            preexec_fn=preexec if cg_dir is not None else None,
        )

        if args.mode == "stdout":
            assert proc.stdout is not None
            stdout_reader = StdoutSinkReader(proc.stdout)
            stdout_reader.start()

        window_q: queue.Queue[tuple[int, int]] = queue.Queue()

        def read_stderr() -> None:
            assert proc is not None and proc.stderr is not None
            for raw in proc.stderr:
                line = raw.decode("utf-8", errors="replace").rstrip("\r\n")
                stderr_lines.append(line)
                m = WINDOW_RE.search(line)
                if m:
                    window_q.put((int(m.group(1)), int(m.group(2))))

        stderr_thread = threading.Thread(target=read_stderr, daemon=True)
        stderr_thread.start()

        # Phase 1: Staged memory + CPU benchmark
        plan: list[tuple[str, int]] = [("idle", 0)]
        for n in stages:
            plan.append((f"burst_{n}", n))
        plan.append(("idle_after", 0))
        for i in range(args.soak):
            plan.append((f"soak_{i + 1}", args.soak_keys))

        results: list[StageResult] = []
        wait_timeout = max(args.window * 4 + 10, 20)
        prev_cpu_ms = read_proc_cpu_ms(proc.pid) or 0.0
        prog_meta: dict[str, int] = {}

        for idx, (stage_name, spray_n) in enumerate(plan):
            spray_s = 0.0
            bpf_pre: dict[str, int] = {}
            cg_pre: dict[str, int] = {}
            prog_pre: dict[str, int] = {}
            prog_post_spray: dict[str, int] = {}

            if idx > 0 and spray_n > 0:
                prog_pre = read_bpf_prog_stats(proc.pid)
                spray_s = spray_udp_distinct(spray_n)
                prog_post_spray = read_bpf_prog_stats(proc.pid)
                bpf_pre = read_bpf_map_memlock(proc.pid)
                cg_pre = read_cgroup_mem(cg_dir)
            elif idx > 0:
                bpf_pre = read_bpf_map_memlock(proc.pid)
                cg_pre = read_cgroup_mem(cg_dir)

            egress_n, cgroups_n = wait_for_window(window_q, proc, wait_timeout)
            if stdout_reader is not None:
                time.sleep(0.05)

            cur_cpu_ms = read_proc_cpu_ms(proc.pid)
            stage_cpu_ms = round(cur_cpu_ms - prev_cpu_ms, 1) if cur_cpu_ms is not None else None
            if cur_cpu_ms is not None:
                prev_cpu_ms = cur_cpu_ms

            if not prog_meta:
                prog_meta = read_bpf_prog_stats(proc.pid)

            sink_stats = (
                otlp_server.take_window_stats()
                if otlp_server is not None
                else stdout_reader.take_window_stats()  # type: ignore[union-attr]
            )
            status = read_proc_status_bytes(proc.pid)
            rollup = read_smaps_rollup_bytes(proc.pid)
            cg_post = read_cgroup_mem(cg_dir)
            bpf_post = read_bpf_map_memlock(proc.pid)

            capture_vmas = stage_name == "idle_after" or (
                args.all_vmas and stage_name in ("idle", f"burst_{max(stages) if stages else 0}")
            )
            vmas = read_top_anon_vmas(proc.pid, args.top_vmas) if capture_vmas else []

            ns_pkt = bpf_ns_per_pkt(prog_pre, prog_post_spray)
            sr = StageResult(
                name=stage_name,
                sprayed=spray_n,
                egress_flushed=egress_n,
                cgroups=cgroups_n,
                spray_ms=round(spray_s * 1000.0, 1),
                sink_posts=sink_stats.posts,
                sink_records=sink_stats.records,
                sink_total_bytes=sink_stats.total_body_bytes,
                sink_max_body_bytes=sink_stats.max_body_bytes,
                sink_invalid_json=sink_stats.invalid_json,
                cpu_ms=stage_cpu_ms,
                bpf_ns_per_pkt=round(ns_pkt, 1) if ns_pkt is not None else None,
                vm_hwm=status.get("VmHWM"),
                vm_rss=status.get("VmRSS"),
                rss_anon=status.get("RssAnon"),
                rss_file=status.get("RssFile"),
                pss=rollup.get("Pss"),
                private_dirty=rollup.get("Private_Dirty"),
                cg_current_predrain=cg_pre.get("current"),
                cg_current=cg_post.get("current"),
                cg_peak=cg_post.get("peak"),
                cg_anon=cg_post.get("anon"),
                cg_kernel=cg_post.get("kernel"),
                bpf_egress_predrain=bpf_pre.get("egress_map"),
                bpf_egress_postdrain=bpf_post.get("egress_map"),
                bpf_ignore_memlock=bpf_post.get("ignore_cidrs_map"),
                top_anon_vmas=vmas,
            )
            results.append(sr)

        # Phase 2: Datapath benchmark with skoped ON (runs after memory stages so it
        # never disturbs memory/OTLP measurements above).
        if not args.no_datapath:
            distinct_n = max(stages) if stages else 16384
            datapath_on = run_datapath_suite(distinct_n, args.udp_hot, args.tcp_mb, pid=proc.pid)

        return {
            "meta": {
                "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
                "binary": str(bin_path),
                "binary_size_bytes": bin_size,
                "version": version,
                "kernel": os.uname().release,
                "arch": os.uname().machine,
                "mode": args.mode,
                "window_seconds": args.window,
                "cgroup_isolated": cg_dir is not None,
                "bpf_jited_bytes": prog_meta.get("bytes_jited"),
                "bpf_xlated_bytes": prog_meta.get("bytes_xlated"),
            },
            "stages": [asdict(r) for r in results],
            "datapath": {"off": datapath_off, "on": datapath_on} if datapath_off and datapath_on else None,
            "stderr_tail": stderr_lines[-10:],
        }

    finally:
        if proc is not None and proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)
        if otlp_server is not None:
            otlp_server.stop()
        if cg_dir is not None:
            try:
                cg_dir.rmdir()
            except OSError:
                pass
        if orig_bpf_stats is not None and orig_bpf_stats != "1":
            try:
                BPF_STATS_SYSCTL.write_text(f"{orig_bpf_stats}\n")
            except OSError:
                pass
        try:
            cfg_path.unlink(missing_ok=True)
        except OSError:
            pass


# ---------------------------------------------------------------------------
# Compact reporting & comparison
# ---------------------------------------------------------------------------


def print_report(data: dict[str, Any], baseline: dict[str, Any] | None = None) -> None:
    meta = data["meta"]
    jit_info = f"  jit={meta['bpf_jited_bytes']}B" if meta.get("bpf_jited_bytes") else ""
    print("=" * 100)
    print(
        f"skoped bench | ver={meta['version']} mode={meta['mode']} win={meta['window_seconds']}s "
        f"bin={fmt_bytes(meta['binary_size_bytes'])}{jit_info} | {meta['arch']} k{meta['kernel']}"
    )
    print("=" * 100)

    # Table 1: Memory + CPU + BPF per stage
    hdr = (
        f"{'stage':<11} {'rows':>6} {'VmRSS':>9} {'VmHWM':>9} {'RssAnon':>9} "
        f"{'PSS':>9} {'cg.cur':>9} {'cg.peak':>9} {'bpf.pre':>9} {'cpu':>7} {'bpf/pkt':>8}"
    )
    print("\nMemory & CPU:")
    print(hdr)
    print("-" * len(hdr))
    for s in data["stages"]:
        print(
            f"{s['name']:<11} {s['egress_flushed']:>6} "
            f"{fmt_bytes(s['vm_rss']):>9} {fmt_bytes(s['vm_hwm']):>9} "
            f"{fmt_bytes(s['rss_anon']):>9} {fmt_bytes(s['pss']):>9} "
            f"{fmt_bytes(s['cg_current']):>9} {fmt_bytes(s['cg_peak']):>9} "
            f"{fmt_bytes(s['bpf_egress_predrain']):>9} "
            f"{fmt_opt_float(s.get('cpu_ms'), '.0f', 'ms'):>7} "
            f"{fmt_opt_float(s.get('bpf_ns_per_pkt'), '.0f', 'ns'):>8}"
        )

    # Table 2: Emitter / wire verification
    ehdr = f"{'stage':<11} {'sprayed':>7} {'flushed':>7} {'recv':>7} {'posts':>6} {'max_body':>10} {'tot_body':>10} {'bad':>4}"
    print("\nEmitter verification:")
    print(ehdr)
    print("-" * len(ehdr))
    for s in data["stages"]:
        print(
            f"{s['name']:<11} {s['sprayed']:>7} {s['egress_flushed']:>7} {s['sink_records']:>7} "
            f"{s['sink_posts']:>6} {fmt_bytes(s['sink_max_body_bytes']):>10} "
            f"{fmt_bytes(s['sink_total_bytes']):>10} {s['sink_invalid_json']:>4}"
        )

    # Table 3: Datapath overhead (skoped OFF vs ON)
    dp = data.get("datapath")
    if dp and dp.get("off") and dp.get("on"):
        off, on = dp["off"], dp["on"]
        dhdr = f"{'workload':<24} {'skoped OFF':>14} {'skoped ON':>14} {'delta':>10} {'BPF ns/pkt':>11}"
        print("\nDatapath overhead (skoped OFF vs ON, loopback 127.0.0.2):")
        print(dhdr)
        print("-" * len(dhdr))
        print(
            f"{'UDP spray (' + str(off['udp_distinct_n']) + ' keys)':<24} "
            f"{off['udp_distinct_us_per_pkt']:>10.2f} us/p "
            f"{on['udp_distinct_us_per_pkt']:>10.2f} us/p "
            f"{fmt_pct_diff(on['udp_distinct_us_per_pkt'], off['udp_distinct_us_per_pkt']):>10} "
            f"{fmt_opt_float(on.get('udp_distinct_bpf_ns'), '.1f', ' ns'):>11}"
        )
        print(
            f"{'UDP hot (' + str(off['udp_hot_n']) + ' pkts)':<24} "
            f"{off['udp_hot_us_per_pkt']:>10.2f} us/p "
            f"{on['udp_hot_us_per_pkt']:>10.2f} us/p "
            f"{fmt_pct_diff(on['udp_hot_us_per_pkt'], off['udp_hot_us_per_pkt']):>10} "
            f"{fmt_opt_float(on.get('udp_hot_bpf_ns'), '.1f', ' ns'):>11}"
        )
        if "tcp_gbps" in off and "tcp_gbps" in on:
            print(
                f"{'TCP bulk (' + str(off['tcp_mb']) + ' MiB)':<24} "
                f"{off['tcp_gbps']:>9.2f} Gbps "
                f"{on['tcp_gbps']:>9.2f} Gbps "
                f"{fmt_pct_diff(on['tcp_gbps'], off['tcp_gbps']):>10} "
                f"{fmt_opt_float(on.get('tcp_bpf_ns'), '.1f', ' ns'):>11}"
            )

    # Table 4: Compact top anonymous VMAs (idle_after only by default)
    for s in data["stages"]:
        vmas = s.get("top_anon_vmas") or []
        if not vmas:
            continue
        print(f"\nTop anonymous VMAs at `{s['name']}`:")
        print(f"  {'Size':>10} {'Rss':>10} {'Anon':>10} {'PrivDirty':>10}  {'perms':<5} name")
        for v in vmas:
            print(
                f"  {fmt_bytes(v['size_bytes']):>10} {fmt_bytes(v['rss_bytes']):>10} "
                f"{fmt_bytes(v['anon_bytes']):>10} {fmt_bytes(v['private_dirty_bytes']):>10}  "
                f"{v['perms']:<5} {v['name']}"
            )

    # Table 5: Compact comparison vs baseline (one row per stage!)
    if baseline is not None:
        base_by_name = {s["name"]: s for s in baseline.get("stages", [])}
        bmeta = baseline.get("meta", {})
        print(
            f"\nDelta vs baseline (ver={bmeta.get('version', '?')}, mode={bmeta.get('mode', '?')}):"
        )
        chdr = f"{'stage':<11} {'VmHWM':>22} {'RssAnon':>22} {'cg.peak':>22} {'max_body':>20}"
        print(chdr)
        print("-" * len(chdr))
        for s in data["stages"]:
            b = base_by_name.get(s["name"])
            if b is None:
                continue
            print(
                f"{s['name']:<11} "
                f"{fmt_delta_bytes(s.get('vm_hwm'), b.get('vm_hwm')):>22} "
                f"{fmt_delta_bytes(s.get('rss_anon'), b.get('rss_anon')):>22} "
                f"{fmt_delta_bytes(s.get('cg_peak'), b.get('cg_peak')):>22} "
                f"{fmt_delta_bytes(s.get('sink_max_body_bytes'), b.get('sink_max_body_bytes')):>20}"
            )


def main() -> None:
    p = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument(
        "--bin",
        default="zig-out/bin/skoped",
        help="Path to skoped binary (default: zig-out/bin/skoped)",
    )
    p.add_argument(
        "--window",
        type=int,
        default=3,
        help="skoped flush window in seconds (default: 3)",
    )
    p.add_argument(
        "--stages",
        default="1000,5000,16384",
        help="Comma-separated UDP burst counts (default: 1000,5000,16384)",
    )
    p.add_argument(
        "--soak",
        type=int,
        default=0,
        help="Extra soak windows after idle_after (default: 0)",
    )
    p.add_argument(
        "--soak-keys",
        type=int,
        default=5000,
        help="Unique UDP destinations per soak window (default: 5000)",
    )
    p.add_argument(
        "--mode",
        choices=("otlp", "stdout"),
        default="otlp",
        help="Emitter mode to benchmark (default: otlp)",
    )
    p.add_argument(
        "--no-datapath",
        action="store_true",
        help="Skip OFF-vs-ON UDP/TCP datapath latency & throughput checks",
    )
    p.add_argument(
        "--udp-hot",
        type=int,
        default=50000,
        help="Packets per round for hot-flow single-key UDP test (default: 50000)",
    )
    p.add_argument(
        "--tcp-mb",
        type=int,
        default=1024,
        help="MiB to stream for TCP bulk loopback test; 0 disables (default: 1024)",
    )
    p.add_argument(
        "--top-vmas",
        type=int,
        default=5,
        help="Number of largest anonymous VMAs to print (default: 5)",
    )
    p.add_argument(
        "--all-vmas",
        action="store_true",
        help="Print VMA table for idle and peak burst as well as idle_after",
    )
    p.add_argument(
        "--save",
        type=Path,
        help="Write full benchmark JSON snapshot to this file",
    )
    p.add_argument(
        "--compare",
        type=Path,
        help="Compare against a previously saved JSON baseline",
    )
    args = p.parse_args()

    def handle_sig(signum: int, _frame: Any) -> None:
        raise KeyboardInterrupt(f"signal {signum}")

    signal.signal(signal.SIGTERM, handle_sig)

    baseline = None
    if args.compare is not None:
        baseline = json.loads(args.compare.read_text(encoding="utf-8"))

    data = run_benchmark(args)

    if args.save is not None:
        args.save.parent.mkdir(parents=True, exist_ok=True)
        args.save.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
        print(f"Saved benchmark snapshot to {args.save}", file=sys.stderr)

    print_report(data, baseline)


if __name__ == "__main__":
    main()
