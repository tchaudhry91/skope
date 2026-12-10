//! By convention, root.zig is the root source file when making a package.
const std = @import("std");
const Io = std.Io;

pub const EGRESS = "egress";
pub const EGRESS_MAP = "egress_map";

const egress_bpf_bytes = @embedFile("egress.bpf.o");
const libbpf = @import("libbpf");

pub fn load_probe(io: Io, name: []const u8) !void {
    _ = name; // Used later
    const bytes: []const u8 = egress_bpf_bytes;
    // load up
    const obj = libbpf.bpf_object__open_mem(bytes.ptr, bytes.len, null);
    if (obj == null) {
        return error.FailedToOpenBPFObject;
    }
    defer libbpf.bpf_object__close(obj);

    const load_ret = libbpf.bpf_object__load(obj);
    if (load_ret != 0) {
        return error.FailedToLoadBPFObject;
    }

    const prog = libbpf.bpf_object__find_program_by_name(obj, EGRESS);
    if (prog == null) {
        return error.FailedToFindObject;
    }

    const map = libbpf.bpf_object__find_map_by_name(obj, EGRESS_MAP); //fix dynamic later
    if (map == null) {
        return error.FailedToLoadMap;
    }

    const cgroup_dir = try std.Io.Dir.openDirAbsolute(io, "/sys/fs/cgroup", .{});
    defer cgroup_dir.close(io);

    const link = libbpf.bpf_program__attach_cgroup(prog, cgroup_dir.handle);
    if (link == null) {
        return error.FailedToLinkProbe;
    }

    std.debug.print("CGROUP Probe ATTACHED!", .{});
    try io.sleep(.fromSeconds(30), .awake);

    const destroy = libbpf.bpf_link__destroy(link);
    if (destroy != 0) {
        return error.FailedToUnlinkProbe;
    }
}

test "bpf object is embedded" {
    try std.testing.expect(bpf.egress_object.len > 0);
    try std.testing.expectEqualSlices(u8, "ELF", bpf.egress_object[1..4]);
}

test "libbpf is loading" {
    std.debug.print("{any}.{any}", .{ libbpf.libbpf_major_version(), libbpf.libbpf_minor_version() });
}

/// The embedded BPF object. Kept alive by a comptime assertion so that the
/// bytes always end up in the binary, even before the loader uses them.
pub const bpf = struct {
    pub const egress_object = egress_bpf_bytes;
    comptime {
        if (!std.mem.eql(u8, egress_object[1..4], "ELF")) @compileError("BPF object is not ELF");
    }
};
