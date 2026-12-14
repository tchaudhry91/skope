const libbpf = @import("libbpf");

const std = @import("std");
const Io = std.Io;

pub const Probe = struct {
    obj: ?*libbpf.bpf_object,
    link: ?*libbpf.bpf_link,

    pub fn deinit(self: *Probe) !void {
        const link = self.link orelse return;
        const destroy = libbpf.bpf_link__destroy(link);
        libbpf.bpf_object__close(self.obj);
        self.obj = null;
        self.link = null;
        if (destroy != 0) {
            return error.FailedToUnlinkProbe;
        }
    }
};

pub fn load(io: Io, bytes: []const u8, name: []const u8) !Probe {
    // load up
    const obj = libbpf.bpf_object__open_mem(bytes.ptr, bytes.len, null);
    if (obj == null) {
        return error.FailedToOpenBPFObject;
    }
    errdefer libbpf.bpf_object__close(obj);

    const load_ret = libbpf.bpf_object__load(obj);
    if (load_ret != 0) {
        return error.FailedToLoadBPFObject;
    }

    const prog = libbpf.bpf_object__find_program_by_name(obj, name.ptr);
    if (prog == null) {
        return error.FailedToFindObject;
    }

    const cgroup_dir = try std.Io.Dir.openDirAbsolute(io, "/sys/fs/cgroup", .{});
    defer cgroup_dir.close(io);

    const link = libbpf.bpf_program__attach_cgroup(prog, cgroup_dir.handle);
    if (link == null) {
        return error.FailedToLinkProbe;
    }
    return .{
        .obj = obj,
        .link = link,
    };
}
