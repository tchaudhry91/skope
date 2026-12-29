#!/usr/bin/env python3
"""Reproducible memory benchmark for skope / skoped (userspace + cgroup + BPF map).

Runs the real `skoped` binary against a local mock OTLP/HTTP collector (or stdout),
sprays deterministic loopback UDP traffic (127.0.0.2:<port>, never leaves the host)
across staged bursts (default: idle -> 1,000 -> 5,000 -> 16,384 -> idle_after),
and records:

  - Userspace RSS breakdown from /proc/<pid>/status & smaps_rollup
    (VmHWM, VmRSS, RssAnon, RssFile, PSS, Private_Dirty)
  - Top anonymous VMAs from /proc/<pid>/smaps (like `pmap -x`)
  - Cgroup v2 memory.current / memory.peak / memory.stat (userspace + kernel BPF)
  - Kernel BPF `egress_map` bytes_memlock (pre-drain peak & post-drain)
  - OTLP HTTP request count, max POST body size, total records & JSON validity

Requires root (CAP_BPF + CAP_NET_ADMIN) to attach the cgroup_skb probe.

Examples:
    zig build -Doptimize=ReleaseSafe
    sudo python3 debug_helpers/mem_bench.py --save /tmp/skope-baseline.json
    # ... make memory optimization & rebuild ...
    sudo python3 debug_helpers/mem_bench.py --compare /tmp/skope-baseline.json
    sudo python3 debug_helpers/mem_bench.py --mode stdout
    sudo python3 debug_helpers/mem_bench.py --stages 5000,16384 --soak 10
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
import subprocess
import sys
import tempfile
import threading
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

# Ignore all private/LAN/link-local ranges + 127.0.0.1 (our local OTLP mock)
# while intentionally allowing 127.0.0.2 (our loopback spray target) through
# so zero benchmark packets ever leave the machine.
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


def fmt_delta(cur: int | None, base: int | None) -> str:
    if cur is None or base is None:
        return "n/a"
    diff = cur - base
    prefix = "+" if diff > 0 else ""
    pct = (diff / base * 100.0) if base else 0.0
    return f"{prefix}{fmt_bytes(diff)} ({prefix}{pct:.1f}%)"


# ---------------------------------------------------------------------------
# Local OTLP/HTTP mock receiver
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


def read_top_anon_vmas(pid: int, limit: int = 8) -> list[dict[str, Any]]:
    """Parse /proc/<pid>/smaps and return the largest anonymous VMAs by RSS."""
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
    # Prefer maps explicitly owned by our skoped PID; fall back by name if pids field absent.
    for match_pid in (True, False):
        for m in maps:
            name = m.get("name")
            if name not in ("egress_map", "ignore_cidrs_map"):
                continue
            if name in result:
                continue
            pids = [p.get("pid") for p in m.get("pids", ())]
            if match_pid and pid not in pids:
                continue
            if "bytes_memlock" in m:
                result[name] = int(m["bytes_memlock"])
    return result


# ---------------------------------------------------------------------------
# Traffic sprayer (100% loopback)
# ---------------------------------------------------------------------------


def spray_udp_loopback(count: int) -> float:
    """Send `count` UDP datagrams to distinct (127.0.0.x, port) pairs.

    Uses an unconnected UDP socket. skoped parses IPv4/UDP headers directly in BPF,
    so every packet produces a distinct `(cgroup_id, dst_ip, dst_port)` key in
    `egress_map` while staying entirely on loopback (`lo`).
    """
    if count <= 0:
        return 0.0
    t0 = time.monotonic()
    payload = b"skope-mem-bench"
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        # 50,000 ports per IP starting at 127.0.0.2 (avoids 127.0.0.1 OTLP sink)
        for i in range(count):
            octet = 2 + (i // 50000)
            port = 10000 + (i % 50000)
            sock.sendto(payload, (f"127.0.0.{octet}", port))
    return time.monotonic() - t0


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

        # Build the stage plan: idle -> configured bursts -> idle_after -> optional soak
        plan: list[tuple[str, int]] = [("idle", 0)]
        for n in stages:
            plan.append((f"burst_{n}", n))
        plan.append(("idle_after", 0))
        for i in range(args.soak):
            plan.append((f"soak_{i + 1}", args.soak_keys))

        # Wait for the first warmup/idle window to sync to a clean boundary.
        # (Window 0 is the `idle` stage itself.)
        results: list[StageResult] = []
        wait_timeout = max(args.window * 4 + 10, 20)

        for idx, (stage_name, spray_n) in enumerate(plan):
            spray_s = 0.0
            bpf_pre: dict[str, int] = {}
            cg_pre: dict[str, int] = {}

            if idx > 0 and spray_n > 0:
                spray_s = spray_udp_loopback(spray_n)
                # Snapshot kernel BPF map & cgroup right after spray, before drain
                bpf_pre = read_bpf_map_memlock(proc.pid)
                cg_pre = read_cgroup_mem(cg_dir)
            elif idx > 0:
                bpf_pre = read_bpf_map_memlock(proc.pid)
                cg_pre = read_cgroup_mem(cg_dir)

            egress_n, cgroups_n = wait_for_window(window_q, proc, wait_timeout)
            # Brief settle for stdout reader thread to drain pipe if in stdout mode
            if stdout_reader is not None:
                time.sleep(0.05)

            sink_stats = (
                otlp_server.take_window_stats()
                if otlp_server is not None
                else stdout_reader.take_window_stats()  # type: ignore[union-attr]
            )
            status = read_proc_status_bytes(proc.pid)
            rollup = read_smaps_rollup_bytes(proc.pid)
            cg_post = read_cgroup_mem(cg_dir)
            bpf_post = read_bpf_map_memlock(proc.pid)

            capture_vmas = stage_name in ("idle", f"burst_{max(stages) if stages else 0}", "idle_after")
            vmas = read_top_anon_vmas(proc.pid, args.top_vmas) if capture_vmas else []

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
            },
            "stages": [asdict(r) for r in results],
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
        try:
            cfg_path.unlink(missing_ok=True)
        except OSError:
            pass


# ---------------------------------------------------------------------------
# Reporting & comparison
# ---------------------------------------------------------------------------


def print_report(data: dict[str, Any], baseline: dict[str, Any] | None = None) -> None:
    meta = data["meta"]
    print("=" * 96)
    print(
        f"skoped Memory Benchmark  |  version={meta['version']}  mode={meta['mode']}  "
        f"window={meta['window_seconds']}s  bin={fmt_bytes(meta['binary_size_bytes'])}"
    )
    print(
        f"Host: {meta['arch']} kernel {meta['kernel']}  |  "
        f"cgroup_isolated={meta['cgroup_isolated']}  |  binary={meta['binary']}"
    )
    print("=" * 96)

    # Table 1: Userspace + Cgroup + BPF memory per stage
    hdr = (
        f"{'stage':<12} {'egress':>6} {'VmRSS':>10} {'VmHWM':>10} {'RssAnon':>10} "
        f"{'RssFile':>10} {'PSS':>10} {'cg.cur':>10} {'cg.peak':>10} {'bpf.pre':>9} {'bpf.post':>9}"
    )
    print("\nMemory breakdown:")
    print(hdr)
    print("-" * len(hdr))
    for s in data["stages"]:
        print(
            f"{s['name']:<12} {s['egress_flushed']:>6} "
            f"{fmt_bytes(s['vm_rss']):>10} {fmt_bytes(s['vm_hwm']):>10} "
            f"{fmt_bytes(s['rss_anon']):>10} {fmt_bytes(s['rss_file']):>10} "
            f"{fmt_bytes(s['pss']):>10} {fmt_bytes(s['cg_current']):>10} "
            f"{fmt_bytes(s['cg_peak']):>10} {fmt_bytes(s['bpf_egress_predrain']):>9} "
            f"{fmt_bytes(s['bpf_egress_postdrain']):>9}"
        )

    # Table 2: Emitter / wire stats
    ehdr = (
        f"{'stage':<12} {'sprayed':>7} {'egress':>7} {'records':>7} "
        f"{'posts':>6} {'max_body':>10} {'tot_body':>10} {'bad_json':>8} {'spray_ms':>9}"
    )
    print("\nEmitter / sink verification:")
    print(ehdr)
    print("-" * len(ehdr))
    for s in data["stages"]:
        print(
            f"{s['name']:<12} {s['sprayed']:>7} {s['egress_flushed']:>7} {s['sink_records']:>7} "
            f"{s['sink_posts']:>6} {fmt_bytes(s['sink_max_body_bytes']):>10} "
            f"{fmt_bytes(s['sink_total_bytes']):>10} {s['sink_invalid_json']:>8} "
            f"{s['spray_ms']:>8.1f}ms"
        )

    # Table 3: Top anonymous VMAs on idle_after (shows retained allocations!) and peak burst
    for s in data["stages"]:
        vmas = s.get("top_anon_vmas") or []
        if not vmas:
            continue
        print(f"\nTop anonymous VMAs at stage `{s['name']}` (sorted by Anonymous):")
        print(f"  {'addr':<27} {'perms':<5} {'Size':>10} {'Rss':>10} {'Anon':>10} {'PrivDirty':>10}  name")
        for v in vmas:
            print(
                f"  {v['addr']:<27} {v['perms']:<5} "
                f"{fmt_bytes(v['size_bytes']):>10} {fmt_bytes(v['rss_bytes']):>10} "
                f"{fmt_bytes(v['anon_bytes']):>10} {fmt_bytes(v['private_dirty_bytes']):>10}  {v['name']}"
            )

    # Optional comparison against saved baseline
    if baseline is not None:
        base_by_name = {s["name"]: s for s in baseline.get("stages", [])}
        bmeta = baseline.get("meta", {})
        print("\n" + "=" * 96)
        print(
            f"Comparison vs baseline (version={bmeta.get('version', '?')}, "
            f"mode={bmeta.get('mode', '?')}, {bmeta.get('timestamp', '?')}):"
        )
        print("=" * 96)
        chdr = f"{'stage':<12} {'metric':<14} {'baseline':>12} {'current':>12} {'delta':>24}"
        print(chdr)
        print("-" * len(chdr))
        metrics = [
            ("VmHWM", "vm_hwm"),
            ("VmRSS", "vm_rss"),
            ("RssAnon", "rss_anon"),
            ("PSS", "pss"),
            ("cg.peak", "cg_peak"),
            ("cg.current", "cg_current"),
            ("max_body", "sink_max_body_bytes"),
        ]
        for s in data["stages"]:
            b = base_by_name.get(s["name"])
            if b is None:
                continue
            for label, key in metrics:
                print(
                    f"{s['name']:<12} {label:<14} "
                    f"{fmt_bytes(b.get(key)):>12} {fmt_bytes(s.get(key)):>12} "
                    f"{fmt_delta(s.get(key), b.get(key)):>24}"
                )
            print("-" * len(chdr))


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
        "--top-vmas",
        type=int,
        default=8,
        help="Number of largest anonymous VMAs to print from /proc/<pid>/smaps (default: 8)",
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

    # Ensure clean teardown on Ctrl+C / SIGTERM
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
